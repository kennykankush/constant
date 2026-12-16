//! Encrypted `.cbrain` streaming container format (`constant-brain/v1`),
//! encrypted transfer receipts (`constant-brain-receipt/v1`), age v1 key
//! management, strict duplicate-key-rejecting JSON parsing, and hardened
//! filesystem staging primitives.
//!
//! Wire format:
//! ```text
//! age-v1 encrypted stream
//! └── authenticated plaintext
//!     ├── magic                 "CBRAIN\0" (7 bytes)
//!     ├── format_version        u16 big-endian (1)
//!     ├── manifest_length       u32 big-endian (<= 16 MiB)
//!     ├── manifest              bounded UTF-8 JSON (no duplicate keys)
//!     └── zstd single frame (window <= 8 MiB)
//!         ├── member 0          u64 big-endian length + exact bytes
//!         ├── member 1          u64 big-endian length + exact bytes
//!         └── ... (strictly in manifest order for `disposition == Included`)
//! ```
//!
//! Security invariants:
//! - No tar headers, archive-controlled paths, permissions, or symlinks.
//! - Closed `MemberKind` enum: the receiver independently enforces
//!   `member.tier == member.kind.canonical_tier()` — an archive can never
//!   promote a hook or config into Tier 1 Core.
//! - Every length, member count, zstd window, total expanded byte budget, and
//!   scrypt KDF work factor is strictly bounded.
//! - Trailing bytes inside zstd, after zstd in age plaintext, or after the age
//!   stream are unconditionally rejected, guaranteeing final-chunk auth.
//! - Never accepts passphrases via command-line arguments; supports hidden
//!   terminal prompts (`rpassword`), passphrase files/env (for automation),
//!   and native `age` post-quantum (`age1pq...`) or classic (`age1...`) keys.

use std::collections::{BTreeMap, HashSet};
#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use age::secrecy::{ExposeSecret, SecretString};
use anyhow::{Context, Result, anyhow, bail};
use serde::de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::alembic::sha256::{self, Sha256Hasher};
use crate::brain::bindings::RepoFingerprintV1;

pub const CBRAIN_MAGIC: &[u8; 7] = b"CBRAIN\0";
pub const CBRAIN_FORMAT_VERSION: u16 = 1;
pub const BRAIN_MANIFEST_SCHEMA: &str = "constant-brain/v1";

pub const RECEIPT_MAGIC: &[u8; 10] = b"CBRECEIPT\0";
pub const RECEIPT_FORMAT_VERSION: u16 = 1;
pub const TRANSFER_RECEIPT_SCHEMA: &str = "constant-brain-receipt/v1";

pub const SANITIZER_VERSION: &str = "constant-sanitizer/v1";

// Resource caps (Phase 2 v1 defaults per architecture contract, tightened for P1-03).
pub const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_RECEIPT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_MEMBERS: usize = 50_000;
pub const MAX_CONFIG_MEMBER_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_LEDGER_MEMBER_BYTES: u64 = 64 * 1024 * 1024; // Shared sender + receiver encoded transport cap (R5-P1-01 / R7-P1-02)
/// Shared parsed in-memory budget (encoded row bytes + per-row structural overhead) enforced
/// IDENTICALLY on both sender (`pack.rs`) and receiver (`unpack.rs`) (`R7-P1-02`).
/// Sized independently from `MAX_LEDGER_MEMBER_BYTES` so any valid 64 MiB ledger fits cleanly
/// while bounding heap allocation across all three JSONL ledgers.
pub const MAX_STAGED_LEDGER_PARSED_BYTES: usize = 256 * 1024 * 1024;
pub const TRAIL_ROW_STRUCTURAL_OVERHEAD: usize = 512;
pub const TOMBSTONE_ROW_STRUCTURAL_OVERHEAD: usize = 512;
pub const ENGRAM_ROW_STRUCTURAL_OVERHEAD: usize =
    std::mem::size_of::<crate::engram::Engram>() + 512;
pub const STRING_HEAP_SLOT_OVERHEAD: usize = std::mem::size_of::<String>() + 32;

/// Estimate parsed heap allocation for a single `TombstoneV1` row, including nested `Vec<String>`
/// slots (`R7-P1-02`), identically across sender (`pack.rs`), receiver preflight, and receiver apply.
pub fn estimated_tombstone_parsed_bytes(
    trimmed_len: usize,
    t: &crate::brain::tombstone::TombstoneV1,
) -> usize {
    let vec_slots = t
        .affected_handles
        .len()
        .saturating_add(t.affected_conversation_ids.len())
        .saturating_add(t.affected_volume_ids.len())
        .saturating_add(t.affected_source_identities.len());
    trimmed_len
        .saturating_add(TOMBSTONE_ROW_STRUCTURAL_OVERHEAD)
        .saturating_add(vec_slots.saturating_mul(STRING_HEAP_SLOT_OVERHEAD))
}

/// Estimate parsed heap allocation for a single `serde_json::Value` trail row, charging nested
/// JSON array elements and object entries (`R7-P1-02`).
pub fn estimated_trail_parsed_bytes(trimmed_len: usize, v: &serde_json::Value) -> usize {
    fn nested_value_overhead(val: &serde_json::Value, depth: usize) -> usize {
        if depth > 64 {
            return 0;
        }
        match val {
            serde_json::Value::Array(arr) => arr
                .len()
                .saturating_mul(std::mem::size_of::<serde_json::Value>().saturating_add(16))
                .saturating_add(
                    arr.iter()
                        .map(|x| nested_value_overhead(x, depth + 1))
                        .fold(0usize, usize::saturating_add),
                ),
            serde_json::Value::Object(map) => map
                .len()
                .saturating_mul(
                    STRING_HEAP_SLOT_OVERHEAD
                        .saturating_add(std::mem::size_of::<serde_json::Value>()),
                )
                .saturating_add(
                    map.values()
                        .map(|x| nested_value_overhead(x, depth + 1))
                        .fold(0usize, usize::saturating_add),
                ),
            serde_json::Value::String(s) => {
                if s.is_empty() {
                    0
                } else {
                    STRING_HEAP_SLOT_OVERHEAD
                }
            }
            _ => 0,
        }
    }
    trimmed_len
        .saturating_add(TRAIL_ROW_STRUCTURAL_OVERHEAD)
        .saturating_add(nested_value_overhead(v, 0))
}

/// Estimate parsed heap allocation for a single `Engram` row, charging ALL nested collections
/// including `provenance.evidence` test ID lists and `constraint_turns` (`R7-P1-02` & `R9-11`)
/// identically across sender, preflight, and apply.
pub fn estimated_engram_parsed_bytes(trimmed_len: usize, eg: &crate::engram::Engram) -> usize {
    let mut string_slots = eg
        .evidence_ids
        .len()
        .saturating_add(eg.legacy_ids.len())
        .saturating_add(eg.veto_events.len());
    let dep_bytes = eg.deps.len().saturating_mul(
        std::mem::size_of::<crate::engram::TrueNameDep>()
            .saturating_add(STRING_HEAP_SLOT_OVERHEAD.saturating_mul(2)),
    );
    let mut evidence_usize_slots = 0usize;
    let prov_bytes = eg.provenance.as_ref().map_or(0, |p| {
        let ev_bytes = p.evidence.as_ref().map_or(0, |ev| {
            string_slots = string_slots
                .saturating_add(ev.initial_tests.passed_ids.len())
                .saturating_add(ev.initial_tests.failed_ids.len())
                .saturating_add(2); // check_sha256 + failure_sha256
            if ev.config_sha256.is_some() {
                string_slots = string_slots.saturating_add(1);
            }
            if let Some(ref ed) = ev.edit {
                if ed.before_sha256.is_some() {
                    string_slots = string_slots.saturating_add(1);
                }
                if ed.after_sha256.is_some() {
                    string_slots = string_slots.saturating_add(1);
                }
            }
            if let Some(ref rt) = ev.recheck_tests {
                string_slots = string_slots
                    .saturating_add(rt.passed_ids.len())
                    .saturating_add(rt.failed_ids.len());
            }
            evidence_usize_slots = evidence_usize_slots.saturating_add(ev.constraint_turns.len());
            std::mem::size_of::<crate::experience::Evidence>()
        });
        std::mem::size_of::<crate::engram::EngramProvenance>().saturating_add(ev_bytes)
    });
    trimmed_len
        .saturating_add(ENGRAM_ROW_STRUCTURAL_OVERHEAD)
        .saturating_add(string_slots.saturating_mul(STRING_HEAP_SLOT_OVERHEAD))
        .saturating_add(
            evidence_usize_slots.saturating_mul(std::mem::size_of::<usize>().saturating_add(8)),
        )
        .saturating_add(dep_bytes)
        .saturating_add(prov_bytes)
}
pub const MAX_DRY_MASTER_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const MAX_TOTAL_EXPANDED_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB total expanded cap
pub const MAX_IN_MEMORY_PLAN_BYTES: usize = 64 * 1024 * 1024; // 64 MiB planning RAM cap (P1-03)
pub const ZSTD_WINDOW_LOG_MAX: u32 = 23; // 8 MiB
pub const DEFAULT_SCRYPT_LOG_N: u8 = 18;
pub const MAX_SCRYPT_LOG_N: u8 = 20;
pub const STREAM_BUF_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackMode {
    Full,
    Delta,
    WithoutSnapshots,
}

impl PackMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Delta => "delta",
            Self::WithoutSnapshots => "without_snapshots",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveTier {
    Core,
    Wiring,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeKind {
    Global,
    Repo,
    HomeRelative,
    Unbound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberDisposition {
    Included,
    RequiresBase,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactOutcome {
    Included,
    Sanitized,
    PendingBinding,
    RequiresReview,
    ExcludedByPolicy,
    UnsupportedFormat,
    RejectedSecret,
    UnstableSource,
}

/// Closed enum of every permitted portable brain artifact kind.
/// The receiver derives tier, validation rules, and destination exclusively
/// from this enum — never trusting archive-supplied paths or tiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberKind {
    // --- Tier 1: Core ---
    ClaudeGlobalMemory,
    ClaudeProjectMemory,
    CodexMemoryV1,
    CodexMemoryV2,
    ClaudeGlobalInstructions,
    CodexGlobalInstructions,
    CodexGlobalInstructionsOverride,
    GeminiGlobalInstructions,
    AntigravityGlobalRules,
    OpenCodeGlobalInstructions,
    AntigravityKnowledgeItem,
    ConstantDryMaster,
    ConstantTrailLedger,
    ConstantEngramsLedger,
    ConstantTombstonesLedger,

    // --- Tier 2: Wiring (always gated behind --apply-wiring --approve-plan) ---
    ClaudeGlobalConfig,
    ClaudeSettings,
    ClaudeRepoSettingsLocal,
    ClaudeHookScript,
    ClaudeCommandOrAgent,
    CodexConfigToml,
    CodexRuleStarlark,
    GeminiSettings,
    OpenCodeConfig,
    ConstantPolicyJson,
    SkillFile,
}

impl MemberKind {
    /// Authoritative tier derived strictly by the receiver.
    pub fn canonical_tier(self) -> ArchiveTier {
        match self {
            Self::ClaudeGlobalMemory
            | Self::ClaudeProjectMemory
            | Self::CodexMemoryV1
            | Self::CodexMemoryV2
            | Self::ClaudeGlobalInstructions
            | Self::CodexGlobalInstructions
            | Self::CodexGlobalInstructionsOverride
            | Self::GeminiGlobalInstructions
            | Self::AntigravityGlobalRules
            | Self::OpenCodeGlobalInstructions
            | Self::AntigravityKnowledgeItem
            | Self::ConstantDryMaster
            | Self::ConstantTrailLedger
            | Self::ConstantEngramsLedger
            | Self::ConstantTombstonesLedger => ArchiveTier::Core,

            Self::ClaudeGlobalConfig
            | Self::ClaudeSettings
            | Self::ClaudeRepoSettingsLocal
            | Self::ClaudeHookScript
            | Self::ClaudeCommandOrAgent
            | Self::CodexConfigToml
            | Self::CodexRuleStarlark
            | Self::GeminiSettings
            | Self::OpenCodeConfig
            | Self::ConstantPolicyJson
            | Self::SkillFile => ArchiveTier::Wiring,
        }
    }

    pub fn max_bytes(self) -> u64 {
        match self {
            Self::ConstantDryMaster => MAX_DRY_MASTER_BYTES,
            Self::ConstantTrailLedger
            | Self::ConstantEngramsLedger
            | Self::ConstantTombstonesLedger => MAX_LEDGER_MEMBER_BYTES,
            _ => MAX_CONFIG_MEMBER_BYTES,
        }
    }

    pub fn is_vault_ledger_or_snapshot(self) -> bool {
        matches!(
            self,
            Self::ConstantDryMaster
                | Self::ConstantTrailLedger
                | Self::ConstantEngramsLedger
                | Self::ConstantTombstonesLedger
        )
    }

    pub fn requires_executable_authority(self) -> bool {
        matches!(
            self,
            Self::ClaudeGlobalConfig
                | Self::ClaudeSettings
                | Self::ClaudeRepoSettingsLocal
                | Self::ClaudeHookScript
                | Self::CodexConfigToml
                | Self::CodexRuleStarlark
                | Self::GeminiSettings
                | Self::OpenCodeConfig
                | Self::ConstantPolicyJson
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveMember {
    pub artifact_id: String,
    pub kind: MemberKind,
    pub tier: ArchiveTier,
    pub scope: ScopeKind,
    /// Stable scope identifier: `"global"`, `repo_key`, `"home:<rel>"`, or `"unbound:<slug>"`.
    pub scope_id: String,
    /// Validated relative POSIX path components inside the scope/runtime artifact namespace.
    pub logical_path: String,
    /// Exact SHA-256 hex digest of the portable payload bytes carried in this archive.
    pub revision_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_revision_sha256: Option<String>,
    pub plaintext_bytes: u64,
    pub disposition: MemberDisposition,
    /// Optional metadata hints (e.g., `volume_sha256`, `conversation_id`, `repo_key`, `outcome`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub meta: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableRepoRecord {
    pub scope_id: String,
    pub scope_kind: ScopeKind,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<RepoFingerprintV1>,
    /// Source-relative hint for HomeRelative workspaces (never used as blind authority).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home_relative_hint: Option<String>,
    /// Source Claude project slug (informational for collision/orphan diagnostics).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_claude_slug: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkillLinkState {
    Valid,
    Broken,
    External,
    Ambiguous,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillLink {
    pub runtime: String,
    pub link_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skill_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_relative_path: Option<String>,
    pub state: SkillLinkState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactOmission {
    pub artifact_id: String,
    pub source_hint: String,
    pub outcome: ArtifactOutcome,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRef {
    pub slot_id: String,
    pub artifact_id: String,
    pub field_pointer: String,
    pub expected_type: String,
    pub resolution_method: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureReceiptSummary {
    pub snapshots_included: usize,
    pub snapshots_referenced_by_base: usize,
    pub snapshots_omitted_without_snapshots: usize,
    pub core_files_included: usize,
    pub wiring_files_included: usize,
    pub skill_files_included: usize,
    pub skill_links_recorded: usize,
    pub omissions_count: usize,
    pub secret_slots_replaced: usize,
    pub tombstones_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrainManifest {
    pub schema: String,
    pub pack_id: String,
    pub origin_id: String,
    pub created_at: String,
    pub mode: PackMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_receipt_sha256: Option<String>,
    /// Optional intended receiver machine ID (populated on `--base` delta packs so a
    /// delta pack built against Machine B's receipt cannot be mis-applied to Machine C — P1-07).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_destination_id: Option<String>,
    pub vault_generation: String,
    pub sanitizer_version: String,
    pub capture_receipt: CaptureReceiptSummary,
    #[serde(default)]
    pub repos: Vec<PortableRepoRecord>,
    #[serde(default)]
    pub members: Vec<ArchiveMember>,
    #[serde(default)]
    pub skill_links: Vec<SkillLink>,
    #[serde(default)]
    pub omissions: Vec<ArtifactOmission>,
    #[serde(default)]
    pub reauth_checklist: Vec<SecretRef>,
}

/// Encrypted receiver-generated acknowledgement for Day-7 incremental deltas.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferReceiptV1 {
    pub schema: String,
    pub receipt_id: String,
    pub parent_pack_id: String,
    pub origin_id: String,
    pub destination_id: String,
    pub created_at: String,
    /// `artifact_id -> revision_sha256` accepted on the destination.
    #[serde(default)]
    pub accepted_artifacts: BTreeMap<String, String>,
    /// Verified immutable Dry Master `volume_sha256` digests present on destination.
    #[serde(default)]
    pub verified_volume_sha256s: Vec<String>,
    /// Cumulative tombstone `event_id`s present on destination.
    #[serde(default)]
    pub tombstone_event_ids: Vec<String>,
}

// ---------------------------------------------------------------------------
// Key Material (zero CLI passphrase args; native PQ + classic age + scrypt)
// ---------------------------------------------------------------------------

pub enum EncryptTarget {
    /// Native age public recipient (`age1pq...` or `age1...`).
    Recipient(Box<dyn age::Recipient + Send>),
    /// Passphrase encrypted with scrypt (`log_n` defaults to `DEFAULT_SCRYPT_LOG_N`).
    Passphrase {
        passphrase: SecretString,
        work_factor: u8,
    },
}

pub enum DecryptKey {
    /// Native age identity (`AGE-SECRET-KEY-PQ-...` or `AGE-SECRET-KEY-1...`).
    Identity(Box<dyn age::Identity>),
    /// Passphrase with bounded scrypt max work factor (`<= MAX_SCRYPT_LOG_N`).
    Passphrase {
        passphrase: SecretString,
        max_work_factor: u8,
    },
}

/// Parse an age recipient file (`age1pq...` or `age1...`), ignoring `#` comments
/// and blank lines. Never invokes SSH or external plugins.
pub fn load_recipient_file(path: &Path) -> Result<EncryptTarget> {
    let raw = read_regular_bounded_no_follow(path, 64 * 1024)?;
    let text = std::str::from_utf8(&raw)
        .with_context(|| format!("recipient file {} is not valid UTF-8", path.display()))?;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        return parse_recipient_str(trimmed);
    }
    bail!("no age recipient found in {}", path.display())
}

pub fn parse_recipient_str(s: &str) -> Result<EncryptTarget> {
    let trimmed = s.trim();
    if let Ok(r) = trimmed.parse::<age::pq::Recipient>() {
        return Ok(EncryptTarget::Recipient(Box::new(r)));
    }
    // Compatibility fallback for classic X25519 age1... keys (constant brain keygen always emits PQ).
    #[allow(deprecated)]
    if let Ok(r) = trimmed.parse::<age::x25519::Recipient>() {
        return Ok(EncryptTarget::Recipient(Box::new(r)));
    }
    bail!(
        "unsupported or invalid age recipient (expected `age1pq...` or `age1...`; SSH/plugin recipients are disabled)"
    )
}

/// Parse an age identity file (`AGE-SECRET-KEY-PQ-...` or `AGE-SECRET-KEY-1...`).
/// Never discovers SSH keys or invokes plugins.
pub fn load_identity_file(path: &Path) -> Result<DecryptKey> {
    let raw = read_regular_bounded_no_follow(path, 64 * 1024)?;
    let text = std::str::from_utf8(&raw)
        .with_context(|| format!("identity file {} is not valid UTF-8", path.display()))?;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        return parse_identity_str(trimmed);
    }
    bail!("no age secret identity found in {}", path.display())
}

pub fn parse_identity_str(s: &str) -> Result<DecryptKey> {
    let trimmed = s.trim();
    if let Ok(id) = trimmed.parse::<age::pq::Identity>() {
        return Ok(DecryptKey::Identity(Box::new(id)));
    }
    if let Ok(id) = trimmed.parse::<age::x25519::Identity>() {
        return Ok(DecryptKey::Identity(Box::new(id)));
    }
    bail!(
        "unsupported or invalid age identity (expected `AGE-SECRET-KEY-PQ-...` or `AGE-SECRET-KEY-1...`; SSH/plugin identities are disabled)"
    )
}

/// Read a passphrase from a file (first line, trailing newline stripped) —
/// keeps passphrases out of argv / `ps`.
pub fn load_passphrase_file(path: &Path) -> Result<SecretString> {
    let raw = read_regular_bounded_no_follow(path, 4096)?;
    let text = std::str::from_utf8(&raw)
        .with_context(|| format!("passphrase file {} is not valid UTF-8", path.display()))?;
    let trimmed = text.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        bail!("passphrase file {} is empty", path.display());
    }
    Ok(SecretString::from(trimmed.to_string()))
}

pub fn load_passphrase_env(var_name: &str) -> Result<SecretString> {
    let val = std::env::var(var_name)
        .with_context(|| format!("passphrase env var `{var_name}` is not set"))?;
    if val.is_empty() {
        bail!("passphrase env var `{var_name}` is empty");
    }
    Ok(SecretString::from(val))
}

pub fn prompt_new_passphrase() -> Result<SecretString> {
    let first = rpassword::prompt_password("Enter passphrase for .cbrain archive: ")
        .context("failed to read passphrase from terminal")?;
    if first.is_empty() {
        bail!("passphrase cannot be empty");
    }
    let second = rpassword::prompt_password("Confirm passphrase: ")
        .context("failed to read confirmation passphrase from terminal")?;
    if first != second {
        bail!("passphrases do not match");
    }
    Ok(SecretString::from(first))
}

pub fn prompt_existing_passphrase() -> Result<SecretString> {
    let pass = rpassword::prompt_password("Enter passphrase to decrypt .cbrain archive: ")
        .context("failed to read passphrase from terminal")?;
    if pass.is_empty() {
        bail!("passphrase cannot be empty");
    }
    Ok(SecretString::from(pass))
}

/// Generate a fresh post-quantum hybrid age identity (`AGE-SECRET-KEY-PQ-...` / `age1pq...`).
pub fn generate_pq_keypair() -> (String, String) {
    let identity = age::pq::Identity::generate();
    let pubkey = identity.to_public().to_string();
    let secret = identity.to_string().expose_secret().to_string();
    (secret, pubkey)
}

pub fn write_keypair_files(key_path: &Path, force: bool) -> Result<(PathBuf, PathBuf, String)> {
    let (secret, pubkey) = generate_pq_keypair();
    let pub_path = PathBuf::from(format!("{}.pub", key_path.display()));
    if !force && (key_path.exists() || pub_path.exists()) {
        bail!(
            "key file already exists at {} (pass --force to overwrite)",
            key_path.display()
        );
    }
    if let Some(parent) = key_path.parent()
        && !parent.as_os_str().is_empty()
    {
        // Only apply 0700 to newly created directories; NEVER silently chmod an existing
        // user-selected parent directory (P1-27)!
        ensure_dir_no_chmod(parent)?;
    }
    let key_content =
        format!("# constant brain post-quantum age identity\n# public key: {pubkey}\n{secret}\n");
    let pub_content = format!("{pubkey}\n");
    write_atomic_file_mode(key_path, key_content.as_bytes(), 0o600, force)?;
    write_atomic_file_mode(&pub_path, pub_content.as_bytes(), 0o644, force)?;
    Ok((key_path.to_path_buf(), pub_path, pubkey))
}

// ---------------------------------------------------------------------------
// Strict duplicate-key-rejecting JSON parser
// ---------------------------------------------------------------------------

struct NoDupValue(serde_json::Value);

struct NoDupSeed;

impl<'de> DeserializeSeed<'de> for NoDupSeed {
    type Value = NoDupValue;

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(NoDupVisitor)
    }
}

struct NoDupVisitor;

impl<'de> Visitor<'de> for NoDupVisitor {
    type Value = NoDupValue;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("valid JSON with no duplicate object keys")
    }

    fn visit_bool<E>(self, v: bool) -> std::result::Result<Self::Value, E> {
        Ok(NoDupValue(serde_json::Value::Bool(v)))
    }

    fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E> {
        Ok(NoDupValue(serde_json::Value::Number(v.into())))
    }

    fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E> {
        Ok(NoDupValue(serde_json::Value::Number(v.into())))
    }

    fn visit_f64<E>(self, v: f64) -> std::result::Result<Self::Value, E>
    where
        E: de::Error,
    {
        let n =
            serde_json::Number::from_f64(v).ok_or_else(|| E::custom("non-finite JSON number"))?;
        Ok(NoDupValue(serde_json::Value::Number(n)))
    }

    fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E> {
        Ok(NoDupValue(serde_json::Value::String(v.to_string())))
    }

    fn visit_string<E>(self, v: String) -> std::result::Result<Self::Value, E> {
        Ok(NoDupValue(serde_json::Value::String(v)))
    }

    fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(NoDupValue(serde_json::Value::Null))
    }

    fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(NoDupValue(serde_json::Value::Null))
    }

    fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut out = Vec::new();
        while let Some(elem) = seq.next_element_seed(NoDupSeed)? {
            out.push(elem.0);
        }
        Ok(NoDupValue(serde_json::Value::Array(out)))
    }

    fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut obj = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if obj.contains_key(&key) {
                return Err(de::Error::custom(format!(
                    "duplicate JSON object key `{key}`"
                )));
            }
            let val = map.next_value_seed(NoDupSeed)?;
            obj.insert(key, val.0);
        }
        Ok(NoDupValue(serde_json::Value::Object(obj)))
    }
}

/// Parse UTF-8 JSON while rejecting duplicate object keys at ANY nesting depth
/// and rejecting trailing non-whitespace tokens.
pub fn parse_json_value_no_duplicate_keys(bytes: &[u8]) -> Result<serde_json::Value> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let val = NoDupSeed
        .deserialize(&mut de)
        .map_err(|e| anyhow!("invalid JSON: {e}"))?;
    de.end()
        .map_err(|e| anyhow!("trailing data after JSON value: {e}"))?;
    Ok(val.0)
}

pub fn parse_json_no_duplicate_keys<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let val = parse_json_value_no_duplicate_keys(bytes)?;
    serde_json::from_value(val).map_err(|e| anyhow!("JSON schema mismatch: {e}"))
}

// ---------------------------------------------------------------------------
// Path validation & hardened filesystem primitives
// ---------------------------------------------------------------------------

/// Validate a portable relative logical path (POSIX `/`-separated components).
/// Rejects empty paths, absolute paths, `..`, `.`, `\`, NUL, control characters,
/// Windows drive prefixes, and trailing/double slashes.
pub fn validate_logical_path(rel: &str) -> Result<Vec<String>> {
    if rel.is_empty() {
        bail!("logical path cannot be empty");
    }
    if rel.starts_with('/') || rel.ends_with('/') {
        bail!("logical path `{rel}` must be relative without leading/trailing slash");
    }
    if rel.contains('\\') || rel.contains('\0') {
        bail!("logical path `{rel}` contains forbidden separator or NUL byte");
    }
    if rel.bytes().any(|b| b < 0x20 || b == 0x7f) {
        bail!("logical path `{rel}` contains control characters");
    }
    let mut parts = Vec::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            bail!("logical path `{rel}` contains invalid component `{seg}`");
        }
        if seg.contains(':') && parts.is_empty() && seg.len() >= 2 && seg.as_bytes()[1] == b':' {
            bail!("logical path `{rel}` contains drive prefix");
        }
        parts.push(seg.to_string());
    }
    Ok(parts)
}

pub fn validate_single_component(name: &str) -> Result<()> {
    let parts = validate_logical_path(name)?;
    if parts.len() != 1 {
        bail!("expected single path component, got `{name}`");
    }
    Ok(())
}

#[cfg(test)]
std::thread_local! {
    /// Test-only hook (`R24` §8.2 #8): injects one-shot `EIO` from `fsync_dir_fd_strict` /
    /// `fsync_dir_strict` so directory-synchronization failure and restart retry are tested!
    pub(crate) static TEST_FSYNC_DIR_FAIL_ONCE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

#[cfg(unix)]
pub(crate) fn fsync_dir_fd_strict(fd: std::os::unix::io::RawFd) -> Result<()> {
    #[cfg(test)]
    if TEST_FSYNC_DIR_FAIL_ONCE.replace(false) {
        return Err(std::io::Error::from_raw_os_error(libc::EIO))
            .context("failed to fsync directory (injected R24 §8.2 #8 EIO)");
    }
    let rc = unsafe { libc::fsync(fd) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        let raw = err.raw_os_error();
        // Use `if` rather than `matches!(..., ENOTSUP | EOPNOTSUPP)` because GNU Linux
        // aliases `ENOTSUP == EOPNOTSUPP`, which triggers `unreachable_patterns` under `-D warnings`!
        if raw != Some(libc::EINVAL)
            && raw != Some(libc::EROFS)
            && raw != Some(libc::ENOTSUP)
            && raw != Some(libc::EOPNOTSUPP)
        {
            return Err(err).context("failed to fsync directory");
        }
    }
    Ok(())
}

/// Open (and optionally create) `dir` strictly from `/` via descriptor-relative
/// `openat(..., O_NOFOLLOW | O_DIRECTORY)` on EVERY component (normalizing ONLY macOS
/// OS-owned `/var -> /private/var` and `/tmp -> /private/tmp` — ZERO pathname-opened
/// symlink-following `$HOME` anchor — P0-06!).
///
/// Only applies `fchmod(fd, mode)` to components ACTUALLY created by `mkdirat` (or to the final
/// leaf when `enforce_existing_leaf_mode == true` for Constant-owned private directories, where
/// UID ownership is also validated — P0-06 & P1-27)!
#[cfg(unix)]
pub(crate) fn open_dir_fd_contained(
    dir: &Path,
    create_mode: Option<u32>,
    enforce_existing_leaf_mode: bool,
) -> Result<std::os::unix::io::OwnedFd> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

    let abs = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(dir)
    };

    // Normalize ONLY OS-owned macOS root symlinks (`/var -> /private/var`, `/tmp -> /private/tmp`)
    // before walking EVERY path segment from `/` with strict `O_NOFOLLOW | O_DIRECTORY` (P0-06)!
    let normalized = {
        #[cfg(target_os = "macos")]
        {
            if let Ok(rest) = abs.strip_prefix("/var") {
                PathBuf::from("/private/var").join(rest)
            } else if let Ok(rest) = abs.strip_prefix("/tmp") {
                PathBuf::from("/private/tmp").join(rest)
            } else {
                abs.clone()
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            abs.clone()
        }
    };
    let rel_tail = normalized
        .strip_prefix("/")
        .unwrap_or(&normalized)
        .to_path_buf();

    let anchor_c = CString::new("/").unwrap();
    let anchor_raw = unsafe {
        libc::open(
            anchor_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if anchor_raw < 0 {
        return Err(std::io::Error::last_os_error()).context("failed to open root directory `/`");
    }
    let mut cur_fd = unsafe { OwnedFd::from_raw_fd(anchor_raw) };

    let comps: Vec<&std::ffi::OsStr> = rel_tail
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s),
            std::path::Component::CurDir => None,
            _ => Some(std::ffi::OsStr::new("..")),
        })
        .collect();

    for (idx, seg) in comps.iter().enumerate() {
        if *seg == std::ffi::OsStr::new("..") {
            bail!("refusing parent traversal in {}", dir.display());
        }
        let seg_c = CString::new(seg.as_bytes())
            .with_context(|| format!("NUL byte in path segment of {}", dir.display()))?;
        let is_last = idx + 1 == comps.len();
        let mut created_seg = false;

        let mut next_raw = unsafe {
            libc::openat(
                cur_fd.as_raw_fd(),
                seg_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_raw < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT)
                && let Some(mode) = create_mode
            {
                #[allow(clippy::unnecessary_cast)]
                let mk_rc = unsafe {
                    libc::mkdirat(cur_fd.as_raw_fd(), seg_c.as_ptr(), mode as libc::mode_t)
                };
                if mk_rc == 0 {
                    created_seg = true;
                } else {
                    let mk_err = std::io::Error::last_os_error();
                    if mk_err.raw_os_error() != Some(libc::EEXIST) {
                        return Err(mk_err).with_context(|| {
                            format!("failed to create directory segment under {}", dir.display())
                        });
                    }
                }
                next_raw = unsafe {
                    libc::openat(
                        cur_fd.as_raw_fd(),
                        seg_c.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
            } else if err.raw_os_error() == Some(libc::ELOOP)
                || err.raw_os_error() == Some(libc::ENOTDIR)
            {
                bail!(
                    "refusing symlink or non-directory component on path to {}",
                    dir.display()
                );
            } else {
                return Err(err)
                    .with_context(|| format!("failed to open directory {}", dir.display()));
            }
        }
        if next_raw < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) || err.raw_os_error() == Some(libc::ENOTDIR)
            {
                bail!(
                    "refusing symlink or non-directory component on path to {}",
                    dir.display()
                );
            }
            return Err(err).with_context(|| format!("failed to open directory {}", dir.display()));
        }
        let next_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
        if created_seg {
            if let Some(mode) = create_mode {
                #[allow(clippy::unnecessary_cast)]
                let _ = unsafe { libc::fchmod(next_fd.as_raw_fd(), mode as libc::mode_t) };
            }
            fsync_dir_fd_strict(cur_fd.as_raw_fd())?;
        } else if is_last && enforce_existing_leaf_mode {
            // Verify UID ownership on Constant-owned private directories (P0-06)!
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let rc = unsafe { libc::fstat(next_fd.as_raw_fd(), &mut st) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("fstat failed on {}", dir.display()));
            }
            let euid = unsafe { libc::geteuid() };
            if euid != 0 && st.st_uid != euid {
                bail!(
                    "refusing private directory {} owned by uid {} (expected {})",
                    dir.display(),
                    st.st_uid,
                    euid
                );
            }
            if let Some(mode) = create_mode {
                #[allow(clippy::unnecessary_cast)]
                let _ = unsafe { libc::fchmod(next_fd.as_raw_fd(), mode as libc::mode_t) };
            }
        }
        cur_fd = next_fd;
    }
    Ok(cur_fd)
}

/// Ensure a parent directory exists via descriptor-relative `openat(..., O_NOFOLLOW)`,
/// applying `0700` ONLY to newly created segments and NEVER mutating permissions of
/// pre-existing user/runtime directories (P0-06 & P1-27).
pub(crate) fn ensure_dir_no_chmod(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let _fd = open_dir_fd_contained(path, Some(0o700), false)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        ensure_root_not_symlinked(path)?;
        fs::create_dir_all(path)
            .with_context(|| format!("failed to create directory {}", path.display()))?;
        Ok(())
    }
}

/// Create a Constant-owned private directory tree with `0700` permissions strictly through
/// descriptor-relative `openat(..., O_NOFOLLOW)` + `mkdirat` + `fchmod` (P0-06).
pub fn create_private_dir_0700(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let _fd = open_dir_fd_contained(path, Some(0o700), true)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        ensure_root_not_symlinked(path)?;
        fs::create_dir_all(path)
            .with_context(|| format!("failed to create directory {}", path.display()))?;
        Ok(())
    }
}

/// Open an existing regular file strictly through an `O_NOFOLLOW` parent-directory FD walk
/// (`open_dir_fd_contained` + `openat(O_RDONLY | O_NOFOLLOW | O_CLOEXEC)`), verifying both
/// regular-file type (`S_IFREG`) and owner compatibility (`P0-06`).
pub fn open_regular_no_follow(path: &Path) -> Result<File> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow!("invalid filename {}", path.display()))?;
        let dir_fd = open_dir_fd_contained(parent, None, false)?;
        let name_c = CString::new(fname.as_bytes())
            .with_context(|| format!("NUL byte in filename {}", path.display()))?;
        let fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed to open regular file {}", path.display()));
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let meta = file
            .metadata()
            .with_context(|| format!("failed to stat {}", path.display()))?;
        if !meta.is_file() {
            bail!("refusing non-regular file {}", path.display());
        }
        use std::os::unix::fs::MetadataExt;
        let euid = unsafe { libc::geteuid() };
        if euid != 0 && meta.uid() != euid {
            bail!(
                "refusing file {} owned by uid {} (expected {})",
                path.display(),
                meta.uid(),
                euid
            );
        }
        Ok(file)
    }

    #[cfg(not(unix))]
    {
        let mut opts = OpenOptions::new();
        opts.read(true);
        let file = opts
            .open(path)
            .with_context(|| format!("failed to open regular file {}", path.display()))?;
        let meta = file
            .metadata()
            .with_context(|| format!("failed to stat {}", path.display()))?;
        if !meta.is_file() {
            bail!("refusing non-regular file {}", path.display());
        }
        Ok(file)
    }
}

/// Open a regular file strictly via `O_NOFOLLOW` parent-FD walk (`S_IFREG`), allowing
/// current-UID OR root-owned (`uid == 0`) system executables ONLY for read-only executable
/// fingerprinting during wiring plan hashing (`P0-06` & `P1-04`).
pub fn open_executable_no_follow(path: &Path) -> Result<File> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow!("invalid filename {}", path.display()))?;
        let dir_fd = open_dir_fd_contained(parent, None, false)?;
        let name_c = CString::new(fname.as_bytes())
            .with_context(|| format!("NUL byte in filename {}", path.display()))?;
        let fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed to open executable {}", path.display()));
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let meta = file
            .metadata()
            .with_context(|| format!("failed to stat {}", path.display()))?;
        if !meta.is_file() {
            bail!("refusing non-regular executable {}", path.display());
        }
        let euid = unsafe { libc::geteuid() };
        if euid != 0 && meta.uid() != euid && meta.uid() != 0 {
            bail!(
                "refusing executable {} owned by untrusted uid {} (expected {} or 0)",
                path.display(),
                meta.uid(),
                euid
            );
        }
        Ok(file)
    }

    #[cfg(not(unix))]
    {
        open_regular_no_follow(path)
    }
}

/// Hash a resolved system/user executable strictly via `open_executable_no_follow` (`P0-06` & `P1-04`).
pub fn hash_executable_file_no_follow(path: &Path) -> Result<(String, u64)> {
    let mut f = open_executable_no_follow(path)?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hasher.finalize(), total))
}

/// Open an existing regular file strictly through an `O_NOFOLLOW` parent-directory FD walk,
/// additionally enforcing Unix current-UID ownership and `st_nlink == 1` (rejecting hard-linked
/// aliases and foreign-owned files for authoritative Constant ledgers & state stores — `P0-06`).
pub fn open_regular_owned_single_link_no_follow(path: &Path) -> Result<File> {
    let file = open_regular_no_follow(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file
            .metadata()
            .with_context(|| format!("failed to fstat {}", path.display()))?;
        let euid = unsafe { libc::geteuid() };
        if euid != 0 && meta.uid() != euid {
            bail!(
                "refusing store {} owned by uid {} (expected {})",
                path.display(),
                meta.uid(),
                euid
            );
        }
        if meta.nlink() != 1 {
            bail!(
                "refusing hard-linked or unlinked store {} (nlink={})",
                path.display(),
                meta.nlink()
            );
        }
    }
    Ok(file)
}

/// Read an authoritative owned single-link regular file strictly via `O_NOFOLLOW` parent-FD walk
/// with hard byte bound (`P0-06`).
pub fn read_regular_owned_single_link_bounded_no_follow(
    path: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>> {
    let file = open_regular_owned_single_link_no_follow(path)?;
    let meta = file
        .metadata()
        .with_context(|| format!("failed to fstat {}", path.display()))?;
    if meta.len() > max_bytes {
        bail!(
            "file {} ({} bytes) exceeds limit ({max_bytes} bytes)",
            path.display(),
            meta.len()
        );
    }
    let mut out = Vec::with_capacity((meta.len().min(64 * 1024 * 1024)) as usize);
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited
        .read_to_end(&mut out)
        .with_context(|| format!("failed to read {}", path.display()))?;
    if out.len() as u64 > max_bytes {
        bail!(
            "file {} grew past limit ({max_bytes} bytes) while reading",
            path.display()
        );
    }
    Ok(out)
}

/// Open or create an advisory flock file strictly inside a descriptor-relative `O_NOFOLLOW`
/// private directory (`0700`) with `O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC` and regular-file
/// + current-UID + single-link verification (`P0-06`).
pub(crate) fn open_lock_file_contained(dir: &Path, file_name: &str) -> Result<File> {
    validate_single_component(file_name)?;
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let dir_fd = open_dir_fd_contained(dir, Some(0o700), true)?;
        let name_c = CString::new(file_name.as_bytes())
            .with_context(|| format!("NUL byte in lock filename `{file_name}`"))?;
        // POSIX 2-step open-or-exclusive-create loop (`O_RDWR | O_NOFOLLOW` -> `O_CREAT | O_EXCL`):
        // avoids Darwin/XNU's concurrent `openat(O_CREAT | O_NOFOLLOW)` spurious `ENOENT` race
        // while staying strictly immune to symlink attacks (`P0-06` & `R6-P1-01`).
        let mut raw_fd: libc::c_int = -1;
        let mut last_err: Option<std::io::Error> = None;
        for _ in 0..8 {
            let fd = unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    name_c.as_ptr(),
                    libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                )
            };
            if fd >= 0 {
                raw_fd = fd;
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                bail!(
                    "refusing symlinked lock file {}/{}",
                    dir.display(),
                    file_name
                );
            }
            if err.raw_os_error() != Some(libc::ENOENT) {
                last_err = Some(err);
                break;
            }
            let cfd = unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    name_c.as_ptr(),
                    libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_RDWR
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600 as libc::c_uint,
                )
            };
            if cfd >= 0 {
                raw_fd = cfd;
                break;
            }
            let cerr = std::io::Error::last_os_error();
            if cerr.raw_os_error() == Some(libc::EEXIST) {
                continue;
            }
            if cerr.raw_os_error() == Some(libc::ELOOP) {
                bail!(
                    "refusing symlinked lock file {}/{}",
                    dir.display(),
                    file_name
                );
            }
            last_err = Some(cerr);
            break;
        }
        if raw_fd < 0 {
            let err = last_err.unwrap_or_else(std::io::Error::last_os_error);
            return Err(err).with_context(|| {
                format!("failed to open lock file {}/{}", dir.display(), file_name)
            });
        }
        let file = unsafe { File::from_raw_fd(raw_fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!("failed to fstat lock file {}/{}", dir.display(), file_name)
            });
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            bail!(
                "refusing non-regular lock file {}/{}",
                dir.display(),
                file_name
            );
        }
        let my_uid = unsafe { libc::geteuid() };
        if my_uid != 0 && st.st_uid != my_uid {
            bail!(
                "refusing lock file {}/{} owned by uid {} (expected {})",
                dir.display(),
                file_name,
                st.st_uid,
                my_uid
            );
        }
        #[allow(clippy::unnecessary_cast)]
        if (st.st_nlink as u64) != 1 {
            bail!(
                "refusing hard-linked or unlinked lock file {}/{} (nlink={})",
                dir.display(),
                file_name,
                st.st_nlink
            );
        }
        #[allow(clippy::unnecessary_cast)]
        let _ = unsafe { libc::fchmod(file.as_raw_fd(), 0o600 as libc::mode_t) };
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)?;
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(dir.join(file_name))?;
        Ok(file)
    }
}

/// Returns `true` ONLY when an `anyhow::Error` chain wraps a concrete OS `ENOENT` /
/// `ErrorKind::NotFound` failure — never matching `EACCES`, `ELOOP`, `ENOTDIR`, or `EIO` (`R10-01`).
#[cfg(unix)]
pub(crate) fn is_anyhow_enoent(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| {
                io_err.kind() == std::io::ErrorKind::NotFound
                    || io_err.raw_os_error() == Some(libc::ENOENT)
            })
    })
}

/// Strict `(st_dev, st_ino)` probe without following symlinks: returns `Ok(None)` ONLY when the
/// parent or leaf is genuinely absent (`ENOENT`), and propagates `EACCES`, `ELOOP`, `ENOTDIR`, or
/// other OS errors instead of concealing them (`R10-01`).
pub(crate) fn stat_dev_ino_no_follow_strict(path: &Path) -> Result<Option<(u64, u64)>> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::AsRawFd;

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow!("invalid filename for stat {}", path.display()))?;
        let dir_fd = match open_dir_fd_contained(parent, None, false) {
            Ok(fd) => fd,
            Err(e) if is_anyhow_enoent(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        let name_c = CString::new(fname.as_bytes())?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                name_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            #[allow(clippy::unnecessary_cast)]
            let id = (st.st_dev as u64, st.st_ino as u64);
            Ok(Some(id))
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                Ok(None)
            } else {
                Err(err).with_context(|| format!("failed to fstatat {}", path.display()))
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(None)
    }
}

/// Return the `(st_dev, st_ino)` identity of an existing path without following symlinks
/// (through a descriptor-relative `open_dir_fd_contained` + `fstatat(AT_SYMLINK_NOFOLLOW)`).
pub fn stat_dev_ino_no_follow(path: &Path) -> Option<(u64, u64)> {
    stat_dev_ino_no_follow_strict(path).ok().flatten()
}

/// Outcome of a preimage-checked atomic file replacement (`P0-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckedReplaceResult {
    Replaced,
    PreimageDrifted,
}

/// Produce a bounded, UTF-8-safe filename prefix (<= 48 bytes) for internal sibling temp/swap/
/// quarantine/conflict names so even maximum-length publishable filenames (up to 255 bytes) never
/// exceed filesystem component limits during publication or crash recovery (`R10-09`).
fn short_sibling_prefix(fname: &str) -> &str {
    const MAX_PFX: usize = 48;
    if fname.len() <= MAX_PFX {
        if fname.is_empty() { "file" } else { fname }
    } else {
        let mut end = MAX_PFX;
        while end > 0 && !fname.is_char_boundary(end) {
            end -= 1;
        }
        if end == 0 { "file" } else { &fname[..end] }
    }
}

/// Checked `unlinkat` wrapper ignoring ONLY `ENOENT` while propagating real filesystem errors
/// (`R10-01` & `R10-02`).
#[cfg(unix)]
fn unlinkat_checked(dir_fd: libc::c_int, name_c: &std::ffi::CString, label: &str) -> Result<()> {
    let rc = unsafe { libc::unlinkat(dir_fd, name_c.as_ptr(), 0) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOENT) {
            return Err(err).with_context(|| format!("failed to unlink {label}"));
        }
    }
    Ok(())
}

/// While a freshly created private staging file descriptor `f` is STILL OPEN (so its inode
/// cannot be recycled), verify that `name_c` in `dir_fd` still refers to the EXACT SAME
/// single-link regular inode before calling `unlinkat` (`R20` Blocker #4).
#[cfg(unix)]
fn unlink_still_open_staging_if_same_inode(
    dir_fd: libc::c_int,
    name_c: &std::ffi::CString,
    f: &File,
    label: &str,
) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    let mut f_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(f.as_raw_fd(), &mut f_st) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("failed to fstat open staging descriptor for {label}"));
    }
    let mut d_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            dir_fd,
            name_c.as_ptr(),
            &mut d_st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(());
        }
        return Err(err).with_context(|| format!("failed to stat staging entry for {label}"));
    }
    #[allow(clippy::unnecessary_cast)]
    if (f_st.st_mode & libc::S_IFMT) == libc::S_IFREG
        && (d_st.st_mode & libc::S_IFMT) == libc::S_IFREG
        && d_st.st_dev == f_st.st_dev
        && d_st.st_ino == f_st.st_ino
        && (d_st.st_nlink as u64) == 1
    {
        unlinkat_checked(dir_fd, name_c, label)?;
    }
    Ok(())
}

/// Ownership-verified cleanup of a closed private staging sibling (`R20` Blocker #4):
/// removes `name_c` ONLY if a held descriptor confirms it is still our single-link
/// `(staging_id, staged_sha)` regular file, preserving any independent replacement untouched!
#[cfg(unix)]
fn cleanup_owned_staging_in_dir_fd(
    dir_fd: libc::c_int,
    name_c: &std::ffi::CString,
    pfx: &str,
    staging_id: (u64, u64),
    staged_sha: &str,
    label: &str,
) -> Result<()> {
    match verify_and_unlink_regular_held_fd_inner(
        dir_fd,
        name_c,
        None,
        pfx,
        Some(staging_id),
        None,
        staged_sha,
        MAX_DRY_MASTER_BYTES,
        1,
        VerifyUnlinkHooks::default(),
    )? {
        VerifyUnlinkOutcome::Unlinked
        | VerifyUnlinkOutcome::AlreadyAbsent
        | VerifyUnlinkOutcome::DifferentInode
        | VerifyUnlinkOutcome::MismatchBeforeUnlink
        | VerifyUnlinkOutcome::AbortedByGate => Ok(()),
        VerifyUnlinkOutcome::BusyRetryable(reason) => {
            bail!("retryable contention cleaning unused staging sibling ({label}): {reason}")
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
                "concurrent edit detected on unused staging sibling ({label}); rescued to {rescued_name}{lease_note}"
            )
        }
    }
}

/// Ownership-verified cleanup of a private staging sibling AFTER `linkat(tmp_c -> target_c)`
/// succeeded (`R20` Blocker #4): drops `tmp_c` via O(1) bracketed 2-link identity check when
/// `tmp_c` and `target_c` still share `staging_id` at `st_nlink == 2`, or falls back to
/// single-link ownership-verified cleanup if `target_c` was concurrently unlinked/replaced,
/// NEVER deleting an independent replacement at `tmp_c`!
#[cfg(unix)]
fn cleanup_post_linkat_staging_in_dir_fd(
    dir_fd: libc::c_int,
    tmp_c: &std::ffi::CString,
    target_c: &std::ffi::CString,
    pfx: &str,
    staging_id: (u64, u64),
    staged_sha: &str,
    label: &str,
) -> Result<()> {
    if bracketed_same_inode_nlink_check_strict(
        dir_fd,
        tmp_c,
        target_c,
        false,
        Some(staging_id),
        Some(2),
        2,
    )?
    .is_some()
    {
        return unlinkat_checked(dir_fd, tmp_c, label);
    }
    cleanup_owned_staging_in_dir_fd(dir_fd, tmp_c, pfx, staging_id, staged_sha, label)
}

/// Create & fsync a private staging temp file in `dest`'s verified parent dirfd, capture
/// its exact `(st_dev, st_ino)`, invoke `before_publish((dev, ino))` BEFORE `linkat` (WAL
/// ownership proof for P0-02 & P0-08!), then publish strictly no-replace via `linkat` + `fsync_dir`.
/// Returns `Ok(Some((dev, ino)))` when published, or `Ok(None)` on `EEXIST` (concurrent creation).
pub fn publish_atomic_no_replace_with_owner_wal<F>(
    dest: &Path,
    bytes: &[u8],
    mode: u32,
    before_publish: F,
) -> Result<Option<(u64, u64)>>
where
    F: FnOnce(Option<(u64, u64)>) -> Result<()>,
{
    publish_atomic_no_replace_with_owner_and_staging_wal(dest, bytes, mode, |id, _| {
        before_publish(id)
    })
}

/// Variant of [`publish_atomic_no_replace_with_owner_wal`] that also journals the private staging
/// temp pathname BEFORE `linkat` so a crash between `linkat(tmp -> dest)` and `unlinkat(tmp)`
/// (`st_nlink == 2`) can cleanly unlink the leftover staging link on restart (`R10-01`).
pub(crate) fn publish_atomic_no_replace_with_owner_and_staging_wal<F>(
    dest: &Path,
    bytes: &[u8],
    mode: u32,
    before_publish: F,
) -> Result<Option<(u64, u64)>>
where
    F: FnOnce(Option<(u64, u64)>, Option<PathBuf>) -> Result<()>,
{
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let parent = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let fname = dest
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow::anyhow!("invalid target filename {}", dest.display()))?;
        let dir_fd = open_dir_fd_contained(parent, Some(0o700), false)?;
        let target_c = CString::new(fname.as_bytes())?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                target_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
        {
            return Ok(None);
        }

        let pfx = short_sibling_prefix(fname);
        let staged_sha = sha256::hex_bytes(bytes);
        let tmp_name = format!(".{pfx}.tmp-{}", Uuid::new_v4());
        let tmp_path = parent.join(&tmp_name);
        let tmp_c = CString::new(tmp_name.as_bytes())?;
        let tmp_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                tmp_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode as libc::c_uint,
            )
        };
        if tmp_raw < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!("failed to create staging temp under {}", parent.display())
            });
        }
        let mut f = unsafe { File::from_raw_fd(tmp_raw) };
        let staging_id = match f
            .write_all(bytes)
            .and_then(|()| fchmod_exact_unix(&f, mode))
            .and_then(|()| f.sync_all())
            .and_then(|()| f.metadata())
        {
            Ok(meta) => (meta.dev(), meta.ino()),
            Err(e) => {
                let _ = unlink_still_open_staging_if_same_inode(
                    dir_fd.as_raw_fd(),
                    &tmp_c,
                    &f,
                    "staging temp",
                );
                drop(f);
                return Err(e.into());
            }
        };
        drop(f);

        // Persist ownership `(dev, ino)` AND staging pathname in WAL BEFORE `linkat` (`R10-01`)!
        if let Err(e) = before_publish(Some(staging_id), Some(tmp_path)) {
            let _ = cleanup_owned_staging_in_dir_fd(
                dir_fd.as_raw_fd(),
                &tmp_c,
                pfx,
                staging_id,
                &staged_sha,
                "staging temp",
            );
            return Err(e);
        }
        // R21 §6.2: Re-verify `tmp_c` still identifies our exact single-link `(staging_id, staged_sha)`
        // AFTER `before_publish` returned `Ok(())`, so an independent file installed at `tmp_c`
        // during durable WAL I/O can NEVER be published into `target_c`!
        if verify_dir_entry_matches_dev_ino_and_sha_inner(
            dir_fd.as_raw_fd(),
            &tmp_c,
            Some(staging_id),
            Some(&staged_sha),
            MAX_DRY_MASTER_BYTES,
            true,
            false,
            None,
        )? != DirEntryOwnership::Matches
        {
            bail!(
                "staging temp for {} was modified or replaced concurrently during WAL callback; refusing to publish (R21 §6.2)",
                dest.display()
            );
        }

        let rc = unsafe {
            libc::linkat(
                dir_fd.as_raw_fd(),
                tmp_c.as_ptr(),
                dir_fd.as_raw_fd(),
                target_c.as_ptr(),
                0,
            )
        };
        let link_err = if rc < 0 {
            Some(std::io::Error::last_os_error())
        } else {
            None
        };
        if let Some(err) = link_err {
            let unlink_res = cleanup_owned_staging_in_dir_fd(
                dir_fd.as_raw_fd(),
                &tmp_c,
                pfx,
                staging_id,
                &staged_sha,
                "staging temp",
            );
            if err.raw_os_error() == Some(libc::EEXIST) {
                unlink_res?;
                return Ok(None);
            }
            return Err(err).with_context(|| format!("failed to publish {}", dest.display()));
        }
        // R21 §6.2: Confirm `target_c` actually received `staging_id` before removing `tmp_c` or
        // reporting `Ok(Some(staging_id))`!
        let mut pub_st: libc::stat = unsafe { std::mem::zeroed() };
        #[allow(clippy::unnecessary_cast)]
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                target_c.as_ptr(),
                &mut pub_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
            || (pub_st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || (pub_st.st_dev as u64, pub_st.st_ino as u64) != staging_id
        {
            bail!(
                "published destination {} does not hold expected staged inode after linkat; refusing to report false staging identity (R21 §6.2)",
                dest.display()
            );
        }
        cleanup_post_linkat_staging_in_dir_fd(
            dir_fd.as_raw_fd(),
            &tmp_c,
            &target_c,
            pfx,
            staging_id,
            &staged_sha,
            "staging temp",
        )?;
        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
        Ok(Some(staging_id))
    }

    #[cfg(not(unix))]
    {
        if dest.exists() {
            return Ok(None);
        }
        before_publish(None, None)?;
        write_atomic_file_mode(dest, bytes, mode, false)?;
        Ok(Some((0, 0)))
    }
}

/// Atomically write a file inside `dest`'s verified `O_NOFOLLOW` parent `dir_fd`, capturing
/// the private staging temp file's exact `(st_dev, st_ino)` and invoking `before_publish`
/// BEFORE `renameat` so Brain-exclusive state backups carry cryptographic + inode ownership
/// proof across crashes (`P0-02` & `P0-06`).
pub fn write_atomic_file_mode_with_owner_wal<F>(
    dest: &Path,
    bytes: &[u8],
    mode: u32,
    before_publish: F,
) -> Result<Option<(u64, u64)>>
where
    F: FnOnce(Option<(u64, u64)>) -> Result<()>,
{
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let parent = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let fname = dest
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow::anyhow!("invalid target filename {}", dest.display()))?;
        let dir_fd = open_dir_fd_contained(parent, Some(0o700), false)?;
        let target_c = CString::new(fname.as_bytes())?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                target_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
            && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
        {
            bail!("refusing to overwrite symlink {}", dest.display());
        }

        let pfx = short_sibling_prefix(fname);
        let staged_sha = sha256::hex_bytes(bytes);
        let tmp_name = format!(".{pfx}.tmp-{}", Uuid::new_v4());
        let tmp_c = CString::new(tmp_name.as_bytes())?;
        let tmp_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                tmp_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode as libc::c_uint,
            )
        };
        if tmp_raw < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!("failed to create staging temp under {}", parent.display())
            });
        }
        let mut f = unsafe { File::from_raw_fd(tmp_raw) };
        let staging_id = match f
            .write_all(bytes)
            .and_then(|()| fchmod_exact_unix(&f, mode))
            .and_then(|()| f.sync_all())
            .and_then(|()| f.metadata())
        {
            Ok(meta) => (meta.dev(), meta.ino()),
            Err(e) => {
                let _ = unlink_still_open_staging_if_same_inode(
                    dir_fd.as_raw_fd(),
                    &tmp_c,
                    &f,
                    "staging temp",
                );
                drop(f);
                return Err(e.into());
            }
        };
        drop(f);

        if let Err(e) = before_publish(Some(staging_id)) {
            let _ = cleanup_owned_staging_in_dir_fd(
                dir_fd.as_raw_fd(),
                &tmp_c,
                pfx,
                staging_id,
                &staged_sha,
                "staging temp",
            );
            return Err(e);
        }
        if verify_dir_entry_matches_dev_ino_and_sha_inner(
            dir_fd.as_raw_fd(),
            &tmp_c,
            Some(staging_id),
            Some(&staged_sha),
            MAX_DRY_MASTER_BYTES,
            true,
            false,
            None,
        )? != DirEntryOwnership::Matches
        {
            bail!(
                "staging temp for {} was modified or replaced concurrently during WAL callback; refusing to publish (R21 §6.2)",
                dest.display()
            );
        }

        let rc = unsafe {
            libc::renameat(
                dir_fd.as_raw_fd(),
                tmp_c.as_ptr(),
                dir_fd.as_raw_fd(),
                target_c.as_ptr(),
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            let _ = cleanup_owned_staging_in_dir_fd(
                dir_fd.as_raw_fd(),
                &tmp_c,
                pfx,
                staging_id,
                &staged_sha,
                "staging temp",
            );
            return Err(err).with_context(|| format!("failed to publish {}", dest.display()));
        }
        let mut pub_st: libc::stat = unsafe { std::mem::zeroed() };
        #[allow(clippy::unnecessary_cast)]
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                target_c.as_ptr(),
                &mut pub_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
            || (pub_st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || (pub_st.st_dev as u64, pub_st.st_ino as u64) != staging_id
        {
            bail!(
                "published destination {} does not hold expected staged inode after renameat; refusing to report false staging identity (R21 §6.2)",
                dest.display()
            );
        }
        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
        Ok(Some(staging_id))
    }

    #[cfg(not(unix))]
    {
        before_publish(None)?;
        write_atomic_file_mode(dest, bytes, mode, true)?;
        Ok(None)
    }
}

/// Recoverable conditional atomic file replacement (`P0-03`):
/// 1. Stages `bytes` into a private `O_EXCL` temp file inside `dest`'s verified `dir_fd`,
///    syncs it, and captures our exact `staging_id = (st_dev, st_ino)`.
/// 2. Hard-links the existing destination entry to a private `.{fname}.displaced-{uuid}`
///    inside that SAME `dir_fd` so the displaced object is retained and independently
#[cfg(unix)]
fn atomic_exchange_in_dir_fd(
    dir_fd: libc::c_int,
    a: &std::ffi::CString,
    b: &std::ffi::CString,
) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        let rc = unsafe {
            libc::renameatx_np(dir_fd, a.as_ptr(), dir_fd, b.as_ptr(), libc::RENAME_SWAP)
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
    #[cfg(target_os = "linux")]
    {
        // Linux RENAME_EXCHANGE = 2
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                dir_fd,
                a.as_ptr(),
                dir_fd,
                b.as_ptr(),
                2u32,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (dir_fd, a, b);
        Err(std::io::Error::from_raw_os_error(libc::ENOTSUP))
    }
}

#[cfg(unix)]
fn is_unsupported_rename_err(err: &std::io::Error) -> bool {
    // Compare `EOPNOTSUPP` separately from `ENOTSUP` because on GNU/Linux (`libc`),
    // `ENOTSUP == EOPNOTSUPP` and placing both in one `matches!` or-pattern triggers
    // `unreachable_patterns` under `-D warnings` (`R9-13`).
    matches!(
        err.raw_os_error(),
        Some(libc::ENOTSUP) | Some(libc::ENOSYS) | Some(libc::EINVAL)
    ) || err.raw_os_error() == Some(libc::EOPNOTSUPP)
}

/// Probe whether `dir_fd`'s underlying filesystem supports at least one non-replacing atomic
/// publication/restoration primitive (`RENAME_EXCL` / `RENAME_NOREPLACE` / `linkat`) using
/// fixed-length, destination-independent temporary siblings BEFORE detaching a live file
/// (`R9-04` & `R10-09`).
#[cfg(unix)]
fn probe_noreplace_capability_in_dir_fd(dir_fd: libc::c_int) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let probe_a = format!(".constant-cap-a-{}", Uuid::new_v4());
    let probe_b = format!(".constant-cap-b-{}", Uuid::new_v4());
    let a_c = CString::new(probe_a.as_bytes())?;
    let b_c = CString::new(probe_b.as_bytes())?;
    let raw = unsafe {
        libc::openat(
            dir_fd,
            a_c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if raw < 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to create non-replacing capability probe");
    }
    let probe_file = unsafe { File::from_raw_fd(raw) };
    let mut probe_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(probe_file.as_raw_fd(), &mut probe_st) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to fstat non-replacing capability probe");
    }
    #[allow(clippy::unnecessary_cast)]
    let probe_id = (probe_st.st_dev as u64, probe_st.st_ino as u64);
    let res = atomic_rename_noreplace_in_dir_fd(dir_fd, &a_c, &b_c);
    // R18 Finding #1: Verify ownership (`probe_id`, `S_IFREG`, `size == 0`) before cleaning up
    // either probe pathname so an independently replaced file is NEVER blindly unlinked!
    let cleanup_probe_if_owned = |cand_c: &CString, label: &str| {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(dir_fd, cand_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }
            != 0
        {
            return;
        }
        #[allow(clippy::unnecessary_cast)]
        let same_empty_probe = (st.st_mode & libc::S_IFMT) == libc::S_IFREG
            && (st.st_dev as u64, st.st_ino as u64) == probe_id
            && st.st_size == 0;
        if same_empty_probe {
            let _ = unlinkat_checked(dir_fd, cand_c, label);
        }
    };
    cleanup_probe_if_owned(&a_c, "capability probe a");
    cleanup_probe_if_owned(&b_c, "capability probe b");
    drop(probe_file);
    res.context(
        "destination filesystem lacks BOTH atomic exchange (RENAME_SWAP/RENAME_EXCHANGE) AND non-replacing rename/hard-link (RENAME_EXCL/RENAME_NOREPLACE/linkat); refusing destructive detach (R9-04)",
    )
}

#[cfg(unix)]
fn fchmod_exact_unix(f: &File, mode: u32) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let target_bits = (mode & 0o777) as libc::mode_t;
    if unsafe { libc::fchmod(f.as_raw_fd(), target_bits) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Deterministic, WAL-derivable isolation companion path (`{name}.iso`) used by
/// `verify_and_unlink_regular_held_fd_inner` so any crash between quarantine rename and final
/// `unlinkat` is 100% discoverable and recoverable on restart (`R16` Blocker #3).
pub(crate) fn iso_sibling_path_for(path: &Path) -> Option<PathBuf> {
    let fname = path.file_name()?.to_str()?;
    if fname.ends_with(".iso") {
        return Some(path.to_path_buf());
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Some(parent.join(format!("{fname}.iso")))
}

/// Strict check whether EITHER `path` OR its deterministic `.iso` companion exists (`R16` #1/#3).
pub(crate) fn sibling_or_iso_exists_strict(path: &Path) -> Result<bool> {
    let check = |p: &Path| -> Result<bool> {
        match fs::symlink_metadata(p) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e).with_context(|| format!("failed to stat {}", p.display())),
        }
    };
    if check(path)? {
        return Ok(true);
    }
    if let Some(iso) = iso_sibling_path_for(path)
        && iso != path
        && check(&iso)?
    {
        return Ok(true);
    }
    Ok(false)
}

/// Outcome of [`restore_frozen_single_link_mode_if_verified`] (`R22` §2.7): distinguishes
/// synchronized completion (`RestoredAndSynced` / `AlreadyTargetModeSynced`) from multi-link or
/// non-eligible skipped files so crash recovery never retires unsynchronized pending-mode intent!
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ModeRestoreOutcome {
    RestoredAndSynced,
    AlreadyTargetModeSynced,
    SkippedMultiLink,
    SkippedNotEligible,
}

#[cfg(all(test, unix))]
type TestVoidHook = std::cell::RefCell<Option<Box<dyn FnMut()>>>;

#[cfg(all(test, unix))]
std::thread_local! {
    /// Test-only hook (`R24` §3.5): runs between pass-2 hash and post-hash `fstat` inside
    /// `restore_frozen_single_link_mode_if_verified_in_dir_fd` to simulate concurrent hard-link
    /// addition mid-hash!
    pub(crate) static TEST_MODE_RESTORE_MID_HASH_HOOK: TestVoidHook =
        const { std::cell::RefCell::new(None) };

    /// Test-only hook (`R24` §3.5): injects one-shot `EIO` from `f.sync_all()` immediately after
    /// `fchmod` inside `restore_frozen_single_link_mode_if_verified_in_dir_fd` so restart re-sync
    /// (`AlreadyTargetModeSynced`) is exercised end-to-end!
    pub(crate) static TEST_MODE_RESTORE_FAIL_SYNC_ONCE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };

    /// Test-only counter (`R25` §6 #7): incremented each time `AlreadyTargetModeSynced` completes
    /// `f.sync_all()` inside `restore_frozen_single_link_mode_if_verified_in_dir_fd`!
    pub(crate) static TEST_MODE_RESTORE_ALREADY_TARGET_SYNC_COUNT: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };

    /// Test-only hook (`R25` §6 #3): runs immediately before pre-exchange destination/source
    /// verification inside `swap_back_displaced_if_dest_owned_with_all_hooks` to test real
    /// concurrent mutation during occupied-target verification!
    pub(crate) static TEST_SWAP_BACK_PRE_EXCHANGE_HOOK: TestVoidHook =
        const { std::cell::RefCell::new(None) };

    /// Test-only hook (`R27` §3.4): runs right after frozen-mode restoration and immediately
    /// before the FIRST vacant-destination rename in `swap_back_displaced_if_dest_owned_with_all_hooks`!
    pub(crate) static TEST_SWAP_BACK_PRE_VACANT_HOOK: TestVoidHook =
        const { std::cell::RefCell::new(None) };

    /// Test-only switch (`R26` §6 #3): when true, `replace_atomic_checked_preimage_mode_with_swap_and_displaced_wal`
    /// aborts immediately AFTER `atomic_exchange_in_dir_fd` returns `Ok(())` (simulating a crash
    /// at the exact post-exchange boundary before displaced-preimage cleanup or swap-back)!
    pub(crate) static TEST_AFTER_EXCHANGE_ABORT_ONCE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };

    /// Test-only switch (`R28` P0-03): injects one-shot late contention (`BusyRetryable`) AFTER
    /// `pre_commit_gate` has run and isolation completed inside `verify_and_unlink_regular_held_fd_inner`!
    pub(crate) static TEST_LATE_CONTENTION_AFTER_ISO_ONCE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };

    /// Test-only counter (`R31` §5): when > 0, `replace_atomic_checked_preimage_mode_with_swap_and_displaced_wal`
    /// decrements it and forces `ENOSYS` from `atomic_exchange_in_dir_fd` so real unsupported-FS
    /// fallback quarantine pairing (`.quarantine-<uuid>`) is exercised deterministically!
    pub(crate) static TEST_FORCE_EXCHANGE_UNSUPPORTED_COUNT: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };

    /// Test-only switch (`R32` P0-02): forces one call to `atomic_rename_noreplace_in_dir_fd_outcome`
    /// to execute the real `linkat` fallback and then return `PartialAfterLink(EAGAIN)` leaving the
    /// 2-link hard-link pair intact!
    pub(crate) static TEST_FORCE_NOREPLACE_LINK_FALLBACK_PARTIAL_ONCE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

#[cfg(test)]
type TestPathHook = std::cell::RefCell<Option<Box<dyn FnMut(&Path)>>>;

#[cfg(all(test, unix))]
std::thread_local! {
    /// Test-only hook (`R34` / `R33` P0-01): runs immediately AFTER `atomic_exchange_in_dir_fd`
    /// succeeds and BEFORE the first post-exchange `fstatat(&swap_c)` (receiving `&swap_path`) so
    /// tests can simulate an independent replacement `X` arriving before the first identity probe!
    pub(crate) static TEST_AFTER_EXCHANGE_BEFORE_STAT_HOOK: TestPathHook =
        const { std::cell::RefCell::new(None) };

    /// Test-only hook (`R32` P0-04): runs immediately AFTER `atomic_exchange_in_dir_fd` pins
    /// `displaced_swap_id` (receiving `&swap_path`) and BEFORE `verify_and_unlink` on `swap_c`!
    pub(crate) static TEST_AFTER_EXCHANGE_BEFORE_VERIFY_HOOK: TestPathHook =
        const { std::cell::RefCell::new(None) };

    /// Test-only hook (`R34` / `R33` P0-02): runs immediately AFTER the first live reverse
    /// exchange puts the displaced object back at `target_c` and BEFORE cleaning `swap_c`
    /// (receiving `&swap_path`) so tests can prove a second reverse exchange is NEVER executed!
    static TEST_AFTER_LIVE_REVERSE_EXCHANGE_HOOK: TestPathHook =
        const { std::cell::RefCell::new(None) };

    /// Test-only hook (`R34` / `R33` P0-04): runs immediately AFTER unsupported-FS fallback
    /// `target_c -> q_c` succeeds and BEFORE the first post-move `fstatat(&q_c)` (receiving
    /// `&q_path`) so tests can simulate `X` arriving before identity acquisition!
    static TEST_AFTER_FALLBACK_QUARANTINE_BEFORE_STAT_HOOK: TestPathHook =
        const { std::cell::RefCell::new(None) };

    /// Test-only hook (`R32` P0-04): runs immediately AFTER unsupported-FS fallback pins
    /// `detached_q_id` (receiving `&q_path`) and BEFORE `verify_displaced_in_dir(&q_c)`!
    static TEST_AFTER_FALLBACK_QUARANTINE_HOOK: TestPathHook =
        const { std::cell::RefCell::new(None) };

    /// Test-only hook (`R33` / `R32` P0-05): runs inside `rescue_held_fd_if_changed_in_dir_fd`
    /// right AFTER `rf.sync_all()` and BEFORE `fstatat(&rescue_tmp_c) == rescue_tmp_id`, receiving
    /// the relative temp filename so tests can simulate concurrent replacement of the rescue temp!
    static TEST_RESCUE_TMP_REPLACE_HOOK: TestPathHook =
        const { std::cell::RefCell::new(None) };

    /// Test-only hook (`R34` / `R33` P0-05): runs inside `rescue_held_fd_if_changed_in_dir_fd`
    /// strictly AFTER `tmp_still_pinned(&rescue_tmp_c)` succeeds and IMMEDIATELY BEFORE the
    /// pathname-based `atomic_rename_noreplace_in_dir_fd` publication (receiving the relative temp
    /// filename) so tests can prove post-publication identity verification catches a late swap!
    static TEST_RESCUE_AFTER_PRECHECK_BEFORE_RENAME_HOOK: TestPathHook =
        const { std::cell::RefCell::new(None) };

    /// Test-only hook (`R34` / `R33` P0-02): runs inside `swap_back_displaced_if_dest_owned_*`
    /// immediately AFTER native recovery exchange succeeds and BEFORE the first post-exchange
    /// `fstatat(&swap_c)` (receiving `&swap_path`)!
    static TEST_AFTER_RECOVERY_EXCHANGE_BEFORE_STAT_HOOK: TestPathHook =
        const { std::cell::RefCell::new(None) };

    /// Test-only hook (`R33` / `R32` P0-02): runs inside `swap_back_displaced_if_dest_owned_*`
    /// immediately AFTER native recovery exchange pins `displaced_swap_id` (receiving `&dest`) so
    /// tests can replace `dest` with a subsequent writer and prove reverse exchange is refused!
    static TEST_AFTER_RECOVERY_EXCHANGE_BEFORE_VERIFY_HOOK: TestPathHook =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
std::thread_local! {
    /// Test-only hook (`R25` §3.3): runs immediately after `before_replace_wal` inside the
    /// digest-only branch of `replace_atomic_checked_preimage_mode_with_swap_wal` with the exact
    /// staged temp path so tests can simulate concurrent replacement of `&tmp` during callback!
    pub(crate) static TEST_DIGEST_ONLY_CALLBACK_TMP_HOOK: TestPathHook =
        const { std::cell::RefCell::new(None) };
}

/// Strictly restore a frozen `0400` mode on `entry_c` inside `dir_fd` ONLY on a single held FD
/// after proving ALL FIVE on that exact descriptor (`R17` Blocker #2, `R22` §2.7, `R24` §3.5):
/// `S_IFREG`, `(mode & 0o7777) == 0o400` (or already at the exact target mode awaiting
/// `f.sync_all()` retry!), **`st_nlink == 1`**, `(st_dev, st_ino)` matches a recorded hint, AND
/// 2-pass streamed SHA-256 + post-hash `fstat` stability match `exp_sha`!
#[cfg(unix)]
fn restore_frozen_single_link_mode_if_verified_in_dir_fd(
    dir_fd: libc::c_int,
    entry_c: &std::ffi::CString,
    restore_modes: &[((u64, u64), &str, u32)],
) -> Result<ModeRestoreOutcome> {
    use std::io::{Seek, SeekFrom};
    use std::os::unix::io::{AsRawFd, FromRawFd};

    if restore_modes.is_empty() {
        return Ok(ModeRestoreOutcome::SkippedNotEligible);
    }
    let raw_fd = unsafe {
        libc::openat(
            dir_fd,
            entry_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::ENOENT) | Some(libc::ELOOP) | Some(libc::ENOTDIR)
        ) {
            return Ok(ModeRestoreOutcome::SkippedNotEligible);
        }
        return Err(err).context("failed to open entry while checking frozen mode restoration");
    }
    let mut f = unsafe { File::from_raw_fd(raw_fd) };
    let mut st_before: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(f.as_raw_fd(), &mut st_before) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to fstat entry while checking frozen mode restoration");
    }
    if (st_before.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Ok(ModeRestoreOutcome::SkippedNotEligible);
    }
    #[allow(clippy::unnecessary_cast)]
    let actual_id = (st_before.st_dev as u64, st_before.st_ino as u64);
    let matching_hints: Vec<(&str, u32)> = restore_modes
        .iter()
        .filter(|&&(id, _, _)| id == actual_id)
        .map(|&(_, sha, mode)| (sha, mode))
        .collect();
    if matching_hints.is_empty() {
        return Ok(ModeRestoreOutcome::SkippedNotEligible);
    }
    #[allow(clippy::unnecessary_cast)]
    let cur_mode_bits = (st_before.st_mode & 0o7777) as u32;
    let eligible_mode = cur_mode_bits == 0o400
        || matching_hints
            .iter()
            .any(|&(_, m)| (m & 0o7777) == cur_mode_bits && cur_mode_bits != 0o400);
    #[allow(clippy::unnecessary_cast)]
    if (st_before.st_nlink as u64) != 1 {
        // R24 §3.5: Retain pending restoration intent for ANY matching inode whose link count != 1
        // while its mode is STILL `0400` OR already at `target_bits` (pending post-fchmod sync)!
        return Ok(if eligible_mode {
            ModeRestoreOutcome::SkippedMultiLink
        } else {
            ModeRestoreOutcome::SkippedNotEligible
        });
    }
    if !eligible_mode {
        return Ok(ModeRestoreOutcome::SkippedNotEligible);
    }
    #[allow(clippy::unnecessary_cast)]
    let expected_size = st_before.st_size as u64;
    if expected_size > MAX_DRY_MASTER_BYTES {
        return Ok(ModeRestoreOutcome::SkippedNotEligible);
    }
    let stream_hash = |file: &mut File| -> Result<(String, u64)> {
        let mut hasher = Sha256Hasher::new();
        let mut buf = [0u8; STREAM_BUF_BYTES];
        let mut total = 0u64;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > MAX_DRY_MASTER_BYTES {
                bail!("file grew past bound while checking frozen mode restoration");
            }
            hasher.update(&buf[..n]);
        }
        Ok((hasher.finalize(), total))
    };
    let (sha1, total1) = stream_hash(&mut f)?;
    if total1 != expected_size {
        return Ok(ModeRestoreOutcome::SkippedNotEligible);
    }
    let Some(&(_, mode_bits)) = matching_hints
        .iter()
        .find(|&&(exp_sha, _)| sha1.eq_ignore_ascii_case(exp_sha))
    else {
        return Ok(ModeRestoreOutcome::SkippedNotEligible);
    };
    if expected_size > 0 {
        f.seek(SeekFrom::Start(0))?;
        let (sha2, total2) = stream_hash(&mut f)?;
        if total2 != expected_size || !sha2.eq_ignore_ascii_case(&sha1) {
            return Ok(ModeRestoreOutcome::SkippedNotEligible);
        }
    }
    #[cfg(test)]
    TEST_MODE_RESTORE_MID_HASH_HOOK.with(|cell| {
        if let Some(cb) = cell.borrow_mut().as_mut() {
            cb();
        }
    });
    let mut st_after: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(f.as_raw_fd(), &mut st_after) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to post-hash fstat entry before frozen mode restoration");
    }
    #[allow(clippy::unnecessary_cast)]
    let still_stable_single_link = (st_after.st_mode & libc::S_IFMT) == libc::S_IFREG
        && st_after.st_dev == st_before.st_dev
        && st_after.st_ino == st_before.st_ino
        && st_after.st_size == st_before.st_size
        && st_after.st_mtime == st_before.st_mtime
        && st_after.st_mtime_nsec == st_before.st_mtime_nsec
        && st_after.st_ctime == st_before.st_ctime
        && st_after.st_ctime_nsec == st_before.st_ctime_nsec
        && (st_after.st_nlink as u64) == 1
        && (st_after.st_mode & 0o7777) == (st_before.st_mode & 0o7777);
    if !still_stable_single_link {
        // R24 §3.5: If an extra hard link appeared or metadata drifted transiently on OUR exact
        // verified inode during hashing, return `SkippedMultiLink` so the caller RETAINS the
        // pending-mode record for a future retry instead of discarding unresolved intent!
        #[allow(clippy::unnecessary_cast)]
        if (st_after.st_mode & libc::S_IFMT) == libc::S_IFREG
            && (st_after.st_dev as u64, st_after.st_ino as u64) == actual_id
            && ((st_after.st_mode & 0o7777) as u32 == 0o400
                || (st_after.st_mode & 0o7777) as u32 == (mode_bits & 0o7777))
        {
            return Ok(ModeRestoreOutcome::SkippedMultiLink);
        }
        return Ok(ModeRestoreOutcome::SkippedNotEligible);
    }
    let target_bits = (mode_bits & 0o7777) as libc::mode_t;
    if cur_mode_bits == (mode_bits & 0o7777) && cur_mode_bits != 0o400 {
        // R22 §2.7: Target mode is already visible (e.g., retry after interrupted `sync_all()`) —
        // unconditionally re-synchronize inode metadata before reporting synced completion!
        f.sync_all()
            .context("failed to fsync already-restored single-link inode")?;
        #[cfg(test)]
        TEST_MODE_RESTORE_ALREADY_TARGET_SYNC_COUNT.set(
            TEST_MODE_RESTORE_ALREADY_TARGET_SYNC_COUNT
                .get()
                .saturating_add(1),
        );
        return Ok(ModeRestoreOutcome::AlreadyTargetModeSynced);
    }
    if cur_mode_bits != 0o400 {
        return Ok(ModeRestoreOutcome::SkippedNotEligible);
    }
    if target_bits != 0o400 {
        if unsafe { libc::fchmod(f.as_raw_fd(), target_bits) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed to restore frozen single-link mode {:04o} via fchmod",
                    mode_bits & 0o7777
                )
            });
        }
        #[cfg(test)]
        if TEST_MODE_RESTORE_FAIL_SYNC_ONCE.replace(false) {
            return Err(std::io::Error::from_raw_os_error(libc::EIO))
                .context("injected post-fchmod sync_all EIO (R24 §3.5)");
        }
        // R21/R22 §2.7: Durably synchronize inode metadata before returning so callers never mark
        // recovery complete while the restored permission bits remain unsynced!
        f.sync_all()
            .context("failed to fsync inode after restoring frozen single-link mode")?;
        return Ok(ModeRestoreOutcome::RestoredAndSynced);
    }
    Ok(ModeRestoreOutcome::SkippedNotEligible)
}

/// Public path-based wrapper around [`restore_frozen_single_link_mode_if_verified_in_dir_fd`] so
/// crash recovery can durably complete a pending `0400 -> original_mode` restoration even if a
/// prior crash happened AFTER unlinking the swap hard-link alias and BEFORE `fchmod`/`sync_all`
/// (`R20`/`R22` §2.7).
pub(crate) fn restore_frozen_single_link_mode_if_verified(
    path: &Path,
    restore_modes: &[((u64, u64), &str, u32)],
) -> Result<ModeRestoreOutcome> {
    if restore_modes.is_empty() {
        return Ok(ModeRestoreOutcome::SkippedNotEligible);
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::AsRawFd;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            return Ok(ModeRestoreOutcome::SkippedNotEligible);
        };
        let dir_fd = match open_dir_fd_contained(parent, None, false) {
            Ok(fd) => fd,
            Err(e) if is_anyhow_enoent(&e) => return Ok(ModeRestoreOutcome::SkippedNotEligible),
            Err(e) => return Err(e),
        };
        let leaf_c = CString::new(fname.as_bytes())?;
        restore_frozen_single_link_mode_if_verified_in_dir_fd(
            dir_fd.as_raw_fd(),
            &leaf_c,
            restore_modes,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (path, restore_modes);
        Ok(ModeRestoreOutcome::SkippedNotEligible)
    }
}

/// Strictly bracketed two-name same-inode verification before dropping redundant link `unlink_c`
/// while `survivor_c` retains the inode (`R18`/`R19`/`R20` Blockers #1, #2, #6):
/// Performs `survivor(1) -> unlink(1) -> survivor(2) -> unlink(2)` (ending on the unlink target
/// immediately before `unlinkat`) and requires:
/// - regular file (or regular/symlink with matching `S_IFMT` when `allow_symlink`),
/// - identical `(st_dev, st_ino)` across ALL FOUR observations (and matching `expected_dev_ino`
///   when supplied),
/// - **IDENTICAL `st_nlink`** across ALL FOUR observations (catching a `3 -> 2` link-count drop
///   when a 3-link `unlink_c` is replaced by an independent file `C` mid-check!),
/// - `st_nlink >= min_nlink` (and `== exact` when `exact_nlink` is `Some(exact)`),
/// - **Fail-closed stat errors (`R20` Blocker #6):** ONLY `ENOENT` maps to `Ok(None)`; real OS
///   errors (`EIO`, `EACCES`, etc.) propagate as `Err`!
#[cfg(unix)]
fn bracketed_same_inode_nlink_check_strict(
    dir_fd: libc::c_int,
    unlink_c: &std::ffi::CString,
    survivor_c: &std::ffi::CString,
    allow_symlink: bool,
    expected_dev_ino: Option<(u64, u64)>,
    exact_nlink: Option<u64>,
    min_nlink: u64,
) -> Result<Option<(u64, u64)>> {
    let stat_no_follow = |name: &std::ffi::CString| -> Result<Option<libc::stat>> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(dir_fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(None);
            }
            return Err(err).context("failed to fstatat during bracketed same-inode verification");
        }
        Ok(Some(st))
    };
    let (Some(s1), Some(u1), Some(s2), Some(u2)) = (
        stat_no_follow(survivor_c)?,
        stat_no_follow(unlink_c)?,
        stat_no_follow(survivor_c)?,
        stat_no_follow(unlink_c)?,
    ) else {
        return Ok(None);
    };
    let kind = s1.st_mode & libc::S_IFMT;
    let kind_ok = if allow_symlink {
        matches!(kind, libc::S_IFREG | libc::S_IFLNK)
    } else {
        kind == libc::S_IFREG
    };
    #[allow(clippy::unnecessary_cast)]
    let n1 = s1.st_nlink as u64;
    #[allow(clippy::unnecessary_cast)]
    let id = (s1.st_dev as u64, s1.st_ino as u64);
    #[allow(clippy::unnecessary_cast)]
    let all_match = kind_ok
        && (u1.st_mode & libc::S_IFMT) == kind
        && (s2.st_mode & libc::S_IFMT) == kind
        && (u2.st_mode & libc::S_IFMT) == kind
        && u1.st_dev == s1.st_dev
        && u1.st_ino == s1.st_ino
        && s2.st_dev == s1.st_dev
        && s2.st_ino == s1.st_ino
        && u2.st_dev == s1.st_dev
        && u2.st_ino == s1.st_ino
        && (u1.st_nlink as u64) == n1
        && (s2.st_nlink as u64) == n1
        && (u2.st_nlink as u64) == n1
        && n1 >= min_nlink
        && exact_nlink.is_none_or(|e| n1 == e)
        && expected_dev_ino.is_none_or(|e| id == e);
    Ok(all_match.then_some(id))
}

/// Recover a deterministic `{path}.iso` companion left behind if `SIGKILL`/crash interrupted
/// `verify_and_unlink_regular_held_fd_inner` after `renameat(path -> path.iso)` and before
/// `unlinkat(path.iso)` (`R16`–`R19` Blocker #3 & #2):
/// - If `{path}.iso` is absent, returns `Ok(())` immediately.
/// - If BOTH `path` AND `{path}.iso` exist as regular files pointing to the EXACT SAME `(dev, ino)`
///   with equal `st_nlink >= 2` across all bracketed observations (interrupted fallback
///   `linkat(path, path.iso)` before `unlinkat(path)`), drops ONLY the redundant `{path}.iso` link
///   with `fsync(dir_fd)`, then restores a frozen `0400` mode on `path` ONLY if `path` is now
///   `st_nlink == 1` and matches `(exp_id, exp_sha)`.
/// - Only restores a frozen `0400` mode on `{path}.iso` when ALL FIVE hold on one held FD:
///   `S_IFREG`, `mode == 0400`, **`st_nlink == 1`** (Constant NEVER freezes multi-link inodes!),
///   `(dev, ino)` match, AND 2-pass streamed SHA-256 match (NEVER altering permissions of an
///   independently edited or multi-link inode!).
/// - Atomically restores `{path}.iso -> path` non-replacing + `fsync(dir_fd)` (failing loudly if
///   `path` exists with a DIFFERENT inode alongside `{path}.iso`).
pub(crate) fn recover_interrupted_iso_sibling(
    path: &Path,
    restore_modes: &[((u64, u64), &str, u32)],
) -> Result<()> {
    recover_interrupted_iso_sibling_with_hooks(path, restore_modes, None, None)
}

/// Ownership-first `.iso` sibling recovery (`R32` P1-01): invokes
/// [`recover_interrupted_iso_sibling`] ONLY when `{path}.iso` positively holds `expected_dev_ino`
/// AND `path` is either absent or holds the exact same `expected_dev_ino`. NEVER renames an
/// unowned `{path}.iso` occupant into `path`, and NEVER unlinks an unrelated shared-inode pair!
pub(crate) fn recover_interrupted_iso_sibling_if_owned(
    path: &Path,
    expected_dev_ino: (u64, u64),
    restore_modes: &[((u64, u64), &str, u32)],
) -> Result<()> {
    #[cfg(unix)]
    {
        let Some(iso_path) = iso_sibling_path_for(path) else {
            return Ok(());
        };
        if iso_path == path {
            return Ok(());
        }
        let Some(iso_id) = stat_dev_ino_no_follow_strict(&iso_path)? else {
            return Ok(());
        };
        if iso_id != expected_dev_ino {
            return Ok(());
        }
        if let Some(p_id) = stat_dev_ino_no_follow_strict(path)?
            && p_id != expected_dev_ino
        {
            return Ok(());
        }
        recover_interrupted_iso_sibling(path, restore_modes)
    }
    #[cfg(not(unix))]
    {
        let _ = expected_dev_ino;
        recover_interrupted_iso_sibling(path, restore_modes)
    }
}

fn recover_interrupted_iso_sibling_with_hooks(
    path: &Path,
    restore_modes: &[((u64, u64), &str, u32)],
    after_first_iso_stat_hook: Option<&dyn Fn()>,
    after_second_iso_stat_hook: Option<&dyn Fn()>,
) -> Result<()> {
    let Some(iso_path) = iso_sibling_path_for(path) else {
        return Ok(());
    };
    if iso_path == path {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::AsRawFd;
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            return Ok(());
        };
        let Some(iso_fname) = iso_path.file_name().and_then(|n| n.to_str()) else {
            return Ok(());
        };
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let dir_fd = match open_dir_fd_contained(parent, None, false) {
            Ok(fd) => fd,
            Err(e) if is_anyhow_enoent(&e) => return Ok(()),
            Err(e) => return Err(e),
        };
        let p_c = CString::new(fname.as_bytes())?;
        let iso_c = CString::new(iso_fname.as_bytes())?;
        let mut iso_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                iso_c.as_ptr(),
                &mut iso_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(());
            }
            return Err(err).with_context(|| {
                format!(
                    "failed to stat deterministic isolation companion {}",
                    iso_path.display()
                )
            });
        }
        if let Some(cb) = after_first_iso_stat_hook {
            cb();
        }
        // R17–R19 Blocker #3/#2: If a fallback `linkat(path, path.iso)` crashed before
        // `unlinkat(path)`, BOTH `path` and `{path}.iso` exist pointing to the exact same regular
        // inode with `st_nlink >= 2`. Require EXACT EQUAL `st_nlink` across EVERY bracketed
        // observation (`iso1 -> p1 -> iso2 -> p2 -> iso3`, ending on the unlink target `iso_c`) so
        // even a `3 -> 2` link-count drop from replacing `P.iso` with `C` can NEVER unlink `C`!
        let mut p_st: libc::stat = unsafe { std::mem::zeroed() };
        let p_exists = if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                p_c.as_ptr(),
                &mut p_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
        {
            true
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                false
            } else {
                return Err(err).with_context(|| {
                    format!(
                        "failed to stat primary path {} alongside isolation companion {}",
                        path.display(),
                        iso_path.display()
                    )
                });
            }
        };
        #[allow(clippy::unnecessary_cast)]
        let initial_nlink = iso_st.st_nlink as u64;
        #[allow(clippy::unnecessary_cast)]
        if p_exists
            && (iso_st.st_mode & libc::S_IFMT) == libc::S_IFREG
            && (p_st.st_mode & libc::S_IFMT) == libc::S_IFREG
            && iso_st.st_dev == p_st.st_dev
            && iso_st.st_ino == p_st.st_ino
            && initial_nlink >= 2
            && (p_st.st_nlink as u64) == initial_nlink
        {
            let mut iso_st2: libc::stat = unsafe { std::mem::zeroed() };
            let mut p_st2: libc::stat = unsafe { std::mem::zeroed() };
            let mut iso_st3: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    iso_c.as_ptr(),
                    &mut iso_st2,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                bail!(
                    "isolation companion {} changed concurrently during two-name recovery (preserving both; R18/R19 Blocker #2)",
                    iso_path.display()
                );
            }
            if let Some(cb) = after_second_iso_stat_hook {
                cb();
            }
            if unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    p_c.as_ptr(),
                    &mut p_st2,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
                || unsafe {
                    libc::fstatat(
                        dir_fd.as_raw_fd(),
                        iso_c.as_ptr(),
                        &mut iso_st3,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } != 0
            {
                bail!(
                    "isolation companion {} or primary {} changed concurrently during two-name recovery (preserving both; R18/R19 Blocker #2)",
                    iso_path.display(),
                    path.display()
                );
            }
            #[allow(clippy::unnecessary_cast)]
            let still_same_linked = (iso_st2.st_mode & libc::S_IFMT) == libc::S_IFREG
                && (p_st2.st_mode & libc::S_IFMT) == libc::S_IFREG
                && (iso_st3.st_mode & libc::S_IFMT) == libc::S_IFREG
                && iso_st2.st_dev == p_st.st_dev
                && iso_st2.st_ino == p_st.st_ino
                && p_st2.st_dev == p_st.st_dev
                && p_st2.st_ino == p_st.st_ino
                && iso_st3.st_dev == p_st.st_dev
                && iso_st3.st_ino == p_st.st_ino
                && (iso_st2.st_nlink as u64) == initial_nlink
                && (p_st2.st_nlink as u64) == initial_nlink
                && (iso_st3.st_nlink as u64) == initial_nlink;
            if !still_same_linked {
                bail!(
                    "isolation companion {} drifted before two-name cleanup alongside {} (preserving both; R18/R19 Blocker #2)",
                    iso_path.display(),
                    path.display()
                );
            }
            unlinkat_checked(
                dir_fd.as_raw_fd(),
                &iso_c,
                &format!(
                    "interrupted fallback two-name isolation companion {}",
                    iso_path.display()
                ),
            )?;
            fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
            restore_frozen_single_link_mode_if_verified_in_dir_fd(
                dir_fd.as_raw_fd(),
                &p_c,
                restore_modes,
            )?;
            return Ok(());
        }
        // R17 Blocker #2: ONLY restore a frozen `0400` mode on a single held FD when `iso_c` is
        // a SINGLE-LINK regular file whose `(dev, ino)` AND 2-pass streamed SHA-256 BOTH match!
        restore_frozen_single_link_mode_if_verified_in_dir_fd(
            dir_fd.as_raw_fd(),
            &iso_c,
            restore_modes,
        )?;
        atomic_rename_noreplace_in_dir_fd(dir_fd.as_raw_fd(), &iso_c, &p_c).with_context(|| {
            format!(
                "interrupted isolation companion {} could not be restored non-replacing to {} (refusing to ignore orphan .iso; R16/R17 Blocker #3)",
                iso_path.display(),
                path.display()
            )
        })?;
        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (
            restore_modes,
            after_first_iso_stat_hook,
            after_second_iso_stat_hook,
        );
        Ok(())
    }
}

/// Explicit error classification for non-replacing rename (`R32` P0-02): distinguishes failures
/// that occurred strictly BEFORE any directory link was created (`BeforeMutation`) from partial
/// `linkat` fallback failures where `dst` may still hold a surviving hard link (`PartialAfterLink`)!
#[cfg(unix)]
enum NoreplaceRenameErr {
    BeforeMutation(std::io::Error),
    PartialAfterLink(std::io::Error),
}

#[cfg(unix)]
impl NoreplaceRenameErr {
    fn into_io_error(self) -> std::io::Error {
        match self {
            Self::BeforeMutation(e) | Self::PartialAfterLink(e) => e,
        }
    }
}

#[cfg(unix)]
fn link_and_unlink_noreplace_in_dir_fd_outcome(
    dir_fd: libc::c_int,
    src: &std::ffi::CString,
    dst: &std::ffi::CString,
    after_link_hook: Option<&dyn Fn()>,
    between_stats_hook: Option<&dyn Fn()>,
    after_src_stat_hook: Option<&dyn Fn()>,
) -> std::result::Result<(), NoreplaceRenameErr> {
    // Capture `src`'s exact `(dev, ino, st_nlink)` BEFORE `linkat` so post-link observations must
    // see `st_nlink >= pre_src.st_nlink + 1` AND remain equal across `dst1 -> src1 -> dst2 -> src2`
    // (ending on `src2` right before `unlinkat(src)` — `R18`/`R19` Blocker #2)!
    let mut pre_src_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            dir_fd,
            src.as_ptr(),
            &mut pre_src_st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(NoreplaceRenameErr::BeforeMutation(
            std::io::Error::last_os_error(),
        ));
    }
    #[allow(clippy::unnecessary_cast)]
    let min_expected_nlink = (pre_src_st.st_nlink as u64).saturating_add(1).max(2);
    let rc = unsafe { libc::linkat(dir_fd, src.as_ptr(), dir_fd, dst.as_ptr(), 0) };
    if rc != 0 {
        return Err(NoreplaceRenameErr::BeforeMutation(
            std::io::Error::last_os_error(),
        ));
    }
    if let Some(cb) = after_link_hook {
        cb();
    }
    let mut dst_st1: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            dir_fd,
            dst.as_ptr(),
            &mut dst_st1,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(NoreplaceRenameErr::PartialAfterLink(
            std::io::Error::last_os_error(),
        ));
    }
    if let Some(cb) = between_stats_hook {
        cb();
    }
    let mut src_st1: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            dir_fd,
            src.as_ptr(),
            &mut src_st1,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(NoreplaceRenameErr::PartialAfterLink(
            std::io::Error::last_os_error(),
        ));
    }
    if let Some(cb) = after_src_stat_hook {
        cb();
    }
    let mut dst_st2: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            dir_fd,
            dst.as_ptr(),
            &mut dst_st2,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(NoreplaceRenameErr::PartialAfterLink(
            std::io::Error::last_os_error(),
        ));
    }
    let mut src_st2: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            dir_fd,
            src.as_ptr(),
            &mut src_st2,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(NoreplaceRenameErr::PartialAfterLink(
            std::io::Error::last_os_error(),
        ));
    }
    #[allow(clippy::unnecessary_cast)]
    let observed_nlink = dst_st1.st_nlink as u64;
    #[allow(clippy::unnecessary_cast)]
    let verified_linked = observed_nlink >= min_expected_nlink
        && dst_st1.st_dev == pre_src_st.st_dev
        && dst_st1.st_ino == pre_src_st.st_ino
        && src_st1.st_dev == pre_src_st.st_dev
        && src_st1.st_ino == pre_src_st.st_ino
        && (src_st1.st_nlink as u64) == observed_nlink
        && dst_st2.st_dev == pre_src_st.st_dev
        && dst_st2.st_ino == pre_src_st.st_ino
        && (dst_st2.st_nlink as u64) == observed_nlink
        && src_st2.st_dev == pre_src_st.st_dev
        && src_st2.st_ino == pre_src_st.st_ino
        && (src_st2.st_nlink as u64) == observed_nlink;
    if !verified_linked {
        return Err(NoreplaceRenameErr::PartialAfterLink(
            std::io::Error::from_raw_os_error(libc::EAGAIN),
        ));
    }
    let urc = unsafe { libc::unlinkat(dir_fd, src.as_ptr(), 0) };
    if urc == 0 {
        Ok(())
    } else {
        Err(NoreplaceRenameErr::PartialAfterLink(
            std::io::Error::last_os_error(),
        ))
    }
}

#[cfg(all(test, unix))]
fn link_and_unlink_noreplace_in_dir_fd_with_hooks(
    dir_fd: libc::c_int,
    src: &std::ffi::CString,
    dst: &std::ffi::CString,
    after_link_hook: Option<&dyn Fn()>,
    between_stats_hook: Option<&dyn Fn()>,
    after_src_stat_hook: Option<&dyn Fn()>,
) -> std::io::Result<()> {
    link_and_unlink_noreplace_in_dir_fd_outcome(
        dir_fd,
        src,
        dst,
        after_link_hook,
        between_stats_hook,
        after_src_stat_hook,
    )
    .map_err(NoreplaceRenameErr::into_io_error)
}

#[cfg(unix)]
fn atomic_rename_noreplace_in_dir_fd_outcome(
    dir_fd: libc::c_int,
    src: &std::ffi::CString,
    dst: &std::ffi::CString,
) -> std::result::Result<(), NoreplaceRenameErr> {
    #[cfg(test)]
    if TEST_FORCE_NOREPLACE_LINK_FALLBACK_PARTIAL_ONCE.replace(false) {
        let rc = unsafe { libc::linkat(dir_fd, src.as_ptr(), dir_fd, dst.as_ptr(), 0) };
        if rc != 0 {
            return Err(NoreplaceRenameErr::BeforeMutation(
                std::io::Error::last_os_error(),
            ));
        }
        return Err(NoreplaceRenameErr::PartialAfterLink(
            std::io::Error::from_raw_os_error(libc::EAGAIN),
        ));
    }
    #[cfg(target_os = "macos")]
    {
        let rc = unsafe {
            libc::renameatx_np(
                dir_fd,
                src.as_ptr(),
                dir_fd,
                dst.as_ptr(),
                libc::RENAME_EXCL,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if is_unsupported_rename_err(&err) {
            return link_and_unlink_noreplace_in_dir_fd_outcome(dir_fd, src, dst, None, None, None);
        }
        Err(NoreplaceRenameErr::BeforeMutation(err))
    }
    #[cfg(target_os = "linux")]
    {
        // Linux RENAME_NOREPLACE = 1; fall back to `linkat` + `unlinkat` when `renameat2` is
        // unsupported by the kernel or underlying filesystem (`R8-P0-01`).
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                dir_fd,
                src.as_ptr(),
                dir_fd,
                dst.as_ptr(),
                1u32,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if is_unsupported_rename_err(&err) {
            return link_and_unlink_noreplace_in_dir_fd_outcome(dir_fd, src, dst, None, None, None);
        }
        Err(NoreplaceRenameErr::BeforeMutation(err))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        link_and_unlink_noreplace_in_dir_fd_outcome(dir_fd, src, dst, None, None, None)
    }
}

#[cfg(unix)]
fn atomic_rename_noreplace_in_dir_fd(
    dir_fd: libc::c_int,
    src: &std::ffi::CString,
    dst: &std::ffi::CString,
) -> std::io::Result<()> {
    atomic_rename_noreplace_in_dir_fd_outcome(dir_fd, src, dst)
        .map_err(NoreplaceRenameErr::into_io_error)
}

/// Recoverable kernel-atomic conditional replacement protocol (`P0-03` & `P1-34`):
/// 1. Stages replacement bytes into a private `.{fname}.swap-{uuid}` sibling inside a verified
///    `O_NOFOLLOW` `dir_fd`, `sync_all()`s, and records its exact `(st_dev, st_ino)`.
/// 2. Persists WAL intent (`staging_dev_ino`, `swap_path`) BEFORE mutating `target`.
/// 3. Atomically exchanges `swap <-> target` in a SINGLE kernel syscall (`renameatx_np(RENAME_SWAP)`
///    on macOS, `SYS_renameat2(RENAME_EXCHANGE)` on Linux, with non-replacing quarantine fallback).
///    After exchange, `swap` holds the ACTUAL displaced object that occupied `target` at the exact
///    instant of replacement (never a pre-swap guess!).
/// 4. Opens `swap` (`O_RDONLY | O_NOFOLLOW`), verifies `fstat` AND stream SHA-256 against the
///    expected preimage; on ANY drift (intervening replacement OR in-place mutation), swaps the
///    displaced object back atomically without ever clobbering a 3rd concurrent writer (preserving
///    conflict objects on double race!) and returns `CheckedReplaceResult::PreimageDrifted`!
pub fn replace_atomic_checked_preimage_mode_with_swap_wal<F>(
    dest: &Path,
    bytes: &[u8],
    mode: u32,
    expected_stat: Option<(u64, u64, u64, i64, i64)>,
    expected_preimage_sha256: Option<&str>,
    before_replace_wal: F,
) -> Result<CheckedReplaceResult>
where
    F: FnMut(Option<(u64, u64)>, Option<PathBuf>) -> Result<()>,
{
    replace_atomic_checked_preimage_mode_with_swap_and_displaced_wal(
        dest,
        bytes,
        mode,
        expected_stat,
        expected_preimage_sha256,
        before_replace_wal,
        |_, _| Ok(()),
    )
}

/// Extended kernel-atomic conditional replacement (`R26` §3.1) that ALSO invokes
/// `before_verified_displaced_unlink(staging_dev_ino, &swap_path)` strictly AFTER verifying the
/// displaced object at `swap_path` matches the expected preimage and strictly BEFORE isolating or
/// unlinking `swap_path` (establishing durable exchange-disposition provenance with zero crash gap)!
pub fn replace_atomic_checked_preimage_mode_with_swap_and_displaced_wal<F, G>(
    dest: &Path,
    bytes: &[u8],
    mode: u32,
    expected_stat: Option<(u64, u64, u64, i64, i64)>,
    expected_preimage_sha256: Option<&str>,
    before_replace_wal: F,
    before_verified_displaced_unlink: G,
) -> Result<CheckedReplaceResult>
where
    F: FnMut(Option<(u64, u64)>, Option<PathBuf>) -> Result<()>,
    G: FnMut(Option<(u64, u64)>, &Path) -> Result<()>,
{
    replace_atomic_checked_preimage_mode_with_full_wal(
        dest,
        bytes,
        mode,
        expected_stat,
        expected_preimage_sha256,
        before_replace_wal,
        |_, _, _| Ok(()),
        before_verified_displaced_unlink,
    )
}

/// Full-provenance conditional replacement (`R32` P0-01): invokes `on_displaced_observed`
/// immediately after native `RENAME_SWAP` pins the exact displaced `(dev, ino)` so restart
/// recovery can distinguish the genuinely displaced object from any later independent occupant
/// even across crashes or `DifferentInode` refusals, and invokes `before_verified_displaced_unlink`
/// strictly before unlinking a verified displaced preimage OR refusing a replaced swap sibling!
#[allow(clippy::too_many_arguments)]
pub(crate) fn replace_atomic_checked_preimage_mode_with_full_wal<F, H, G>(
    dest: &Path,
    bytes: &[u8],
    mode: u32,
    expected_stat: Option<(u64, u64, u64, i64, i64)>,
    expected_preimage_sha256: Option<&str>,
    mut before_replace_wal: F,
    mut on_displaced_observed: H,
    mut before_verified_displaced_unlink: G,
) -> Result<CheckedReplaceResult>
where
    F: FnMut(Option<(u64, u64)>, Option<PathBuf>) -> Result<()>,
    H: FnMut(Option<(u64, u64)>, &Path, (u64, u64)) -> Result<()>,
    G: FnMut(Option<(u64, u64)>, &Path) -> Result<()>,
{
    #[cfg(not(unix))]
    let _ = (
        &mut on_displaced_observed,
        &mut before_verified_displaced_unlink,
    );
    let Some((exp_dev, exp_ino, exp_size, exp_mt, exp_mtn)) = expected_stat else {
        if let Some(exp_sha) = expected_preimage_sha256 {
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
                Ok(m)
                    if !m.file_type().is_symlink()
                        && m.is_file()
                        && m.len() == bytes.len() as u64 =>
                {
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
            return Ok(CheckedReplaceResult::Replaced);
        }
        // No pre-existing file expected: delegate to strict no-replace creation.
        return match publish_atomic_no_replace_with_owner_wal(dest, bytes, mode, |id| {
            before_replace_wal(id, None)
        })? {
            Some(_) => Ok(CheckedReplaceResult::Replaced),
            None => Ok(CheckedReplaceResult::PreimageDrifted),
        };
    };

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let parent = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let fname = dest
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow::anyhow!("invalid target filename {}", dest.display()))?;
        let dir_fd = open_dir_fd_contained(parent, Some(0o700), false)?;
        let target_c = CString::new(fname.as_bytes())?;
        let pfx = short_sibling_prefix(fname);

        let stat_matches = |st: &libc::stat| -> bool {
            #[allow(clippy::unnecessary_cast)]
            let ok = (st.st_mode & libc::S_IFMT) == libc::S_IFREG
                && st.st_dev as u64 == exp_dev
                && st.st_ino as u64 == exp_ino
                && st.st_size as u64 == exp_size
                && st.st_mtime == exp_mt
                && st.st_mtime_nsec == exp_mtn
                && (st.st_nlink as u64) == 1;
            ok
        };

        // Fast pre-check BEFORE creating temp file or recording WAL intent if already drifted.
        let mut pre_st: libc::stat = unsafe { std::mem::zeroed() };
        let pre_rc = unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                target_c.as_ptr(),
                &mut pre_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if pre_rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(CheckedReplaceResult::PreimageDrifted);
            }
            return Err(err).with_context(|| {
                format!(
                    "failed to stat {} during conditional replace preimage check",
                    dest.display()
                )
            });
        }
        if !stat_matches(&pre_st) {
            return Ok(CheckedReplaceResult::PreimageDrifted);
        }

        // 0b. Pre-check destination idle (`flock` + zero other open FDs) BEFORE staging or
        //     recording any WAL entry (`R10-02`, R12 Blocker #1/#2). Contention returns a
        //     retryable `Err` without creating or discarding a journaled staging file!
        if let Some(reason) =
            check_dir_entry_idle_no_lock_or_open_fd(dir_fd.as_raw_fd(), &target_c, false)?
        {
            bail!(
                "retryable contention on {} before conditional replace: {reason}",
                dest.display()
            );
        }

        // 1. Stage replacement bytes in private `.{pfx}.swap-{uuid}` & capture `(st_dev, st_ino)`.
        let swap_name = format!(".{pfx}.swap-{}", Uuid::new_v4());
        let swap_path = parent.join(&swap_name);
        let swap_c = CString::new(swap_name.as_bytes())?;
        let swap_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                swap_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode as libc::c_uint,
            )
        };
        if swap_raw < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed to create replace swap file under {}",
                    parent.display()
                )
            });
        }
        let mut f = unsafe { File::from_raw_fd(swap_raw) };
        let staged_sha = sha256::hex_bytes(bytes);
        let staging_id = match f
            .write_all(bytes)
            .and_then(|()| fchmod_exact_unix(&f, mode))
            .and_then(|()| f.sync_all())
            .and_then(|()| f.metadata())
        {
            Ok(meta) => (meta.dev(), meta.ino()),
            Err(e) => {
                let _ = unlink_still_open_staging_if_same_inode(
                    dir_fd.as_raw_fd(),
                    &swap_c,
                    &f,
                    "replace swap temp",
                );
                drop(f);
                return Err(e.into());
            }
        };
        drop(f);

        // 2. Persist WAL intent (`staging_id`, `swap_path`) BEFORE exchanging with `target_c`.
        //    R20 Blocker #4: Never blindly unlink `swap_c` if `before_replace_wal` fails — an
        //    independent file may have replaced `swap_c` during durable WAL I/O!
        if let Err(e) = before_replace_wal(Some(staging_id), Some(swap_path)) {
            let _ = cleanup_owned_staging_in_dir_fd(
                dir_fd.as_raw_fd(),
                &swap_c,
                pfx,
                staging_id,
                &staged_sha,
                "replace swap temp",
            );
            return Err(e);
        }
        // R21 §6.2 / R30 P1-02: Verify `swap_c` still holds our exact single-link `(staging_id,
        // staged_sha)` with two-pass confirmation hashing AFTER `before_replace_wal` returns
        // `Ok(())` so an independent file or same-inode edit during WAL I/O is NEVER exchanged!
        if verify_dir_entry_matches_dev_ino_and_sha_inner(
            dir_fd.as_raw_fd(),
            &swap_c,
            Some(staging_id),
            Some(&staged_sha),
            MAX_DRY_MASTER_BYTES,
            true,
            true,
            None,
        )? != DirEntryOwnership::Matches
        {
            bail!(
                "staging swap file for {} was modified or replaced concurrently during WAL callback; refusing to exchange (R21 §6.2 / R30 P1-02)",
                dest.display()
            );
        }

        // Verify displaced preimage (including `st_nlink == 1`, pre/post fstat, 2-pass hash, and
        // live-FD post-unlink verification/rescue — `R10-02`)!
        let verify_displaced_in_dir = |name_c: &CString| -> Result<bool> {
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
                return Err(std::io::Error::last_os_error())
                    .context("failed to fstat displaced preimage");
            }
            if !stat_matches(&f_st) {
                return Ok(false);
            }
            if let Some(exp_sha) = expected_preimage_sha256 {
                let stream_pass = |file: &mut File| -> Result<bool> {
                    let mut hasher = Sha256Hasher::new();
                    let mut buf = [0u8; STREAM_BUF_BYTES];
                    let mut total = 0u64;
                    loop {
                        let n = file.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        total = total.saturating_add(n as u64);
                        if total > exp_size {
                            return Ok(false);
                        }
                        hasher.update(&buf[..n]);
                    }
                    Ok(total == exp_size && hasher.finalize() == exp_sha)
                };
                let same_inode_meta = |a: &libc::stat, b: &libc::stat| -> bool {
                    #[allow(clippy::unnecessary_cast)]
                    let ok = a.st_dev == b.st_dev
                        && a.st_ino == b.st_ino
                        && a.st_size == b.st_size
                        && a.st_mtime == b.st_mtime
                        && a.st_mtime_nsec == b.st_mtime_nsec
                        && a.st_ctime == b.st_ctime
                        && a.st_ctime_nsec == b.st_ctime_nsec
                        && (b.st_nlink as u64) == 1;
                    ok
                };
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
        };

        // R33 P0-01: Re-verify `target_c` STILL holds `(exp_dev, exp_ino)` immediately AFTER
        // `before_replace_wal` and BEFORE `atomic_exchange_in_dir_fd` so any writer replacing
        // `target_c` during WAL I/O is NEVER displaced from `target_c`!
        let cleanup_staged_swap = || -> Result<()> {
            cleanup_owned_staging_in_dir_fd(
                dir_fd.as_raw_fd(),
                &swap_c,
                pfx,
                staging_id,
                &staged_sha,
                &format!("unused staging sibling for {}", dest.display()),
            )?;
            fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
            Ok(())
        };
        let mut pre_ex_t_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                target_c.as_ptr(),
                &mut pre_ex_t_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                cleanup_staged_swap()?;
                return Ok(CheckedReplaceResult::PreimageDrifted);
            }
            let _ = cleanup_staged_swap();
            return Err(err).with_context(|| {
                format!(
                    "failed pre-exchange fstatat on {} after before_replace_wal (R33 P0-01)",
                    dest.display()
                )
            });
        }
        #[allow(clippy::unnecessary_cast)]
        if (pre_ex_t_st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || (pre_ex_t_st.st_dev as u64, pre_ex_t_st.st_ino as u64) != (exp_dev, exp_ino)
        {
            cleanup_staged_swap()?;
            return Ok(CheckedReplaceResult::PreimageDrifted);
        }

        // 3. Single-syscall atomic exchange `swap_c <-> target_c` (`RENAME_SWAP` / `RENAME_EXCHANGE`).
        //    After exchange, `swap_c` holds the LITERAL object displaced from `target_c`!
        let exchange_res = {
            #[cfg(test)]
            let forced_enosys = TEST_FORCE_EXCHANGE_UNSUPPORTED_COUNT.with(|c| {
                let n = c.get();
                if n > 0 {
                    c.set(n - 1);
                    true
                } else {
                    false
                }
            });
            #[cfg(not(test))]
            let forced_enosys = false;
            if forced_enosys {
                Err(std::io::Error::from_raw_os_error(libc::ENOSYS))
            } else {
                atomic_exchange_in_dir_fd(dir_fd.as_raw_fd(), &swap_c, &target_c)
            }
        };
        match exchange_res {
            Ok(()) => {
                #[cfg(test)]
                if TEST_AFTER_EXCHANGE_ABORT_ONCE.replace(false) {
                    bail!(
                        "simulated crash immediately after atomic exchange for {} (R26 §6 #3)",
                        dest.display()
                    );
                }
                let swap_path_full = parent.join(&swap_name);
                #[cfg(test)]
                TEST_AFTER_EXCHANGE_BEFORE_STAT_HOOK.with(|cell| {
                    if let Some(cb) = cell.borrow_mut().as_mut() {
                        cb(&swap_path_full);
                    }
                });
                // R32 P0-04 / R33 P0-01: Immediately pin the exact `(dev, ino)` of the displaced
                // object now sitting at `swap_c` BEFORE recording observation or verifying!
                let mut disp_st_now: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(
                        dir_fd.as_raw_fd(),
                        swap_c.as_ptr(),
                        &mut disp_st_now,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } != 0
                {
                    let st_err = std::io::Error::last_os_error();
                    let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                        Ok(()) => String::new(),
                        Err(se) => format!("; AND directory fsync failed ({se})"),
                    };
                    return Err(st_err).context(format!(
                        "failed pinning displaced swap identity at {} after exchange for {} (preserving both; R32 P0-04){sync_note}",
                        swap_path_full.display(),
                        dest.display()
                    ));
                }
                #[allow(clippy::unnecessary_cast)]
                let displaced_swap_id: (u64, u64) =
                    (disp_st_now.st_dev as u64, disp_st_now.st_ino as u64);
                // R33 P0-01: Because POSIX `RENAME_SWAP` / `RENAME_EXCHANGE` does NOT return the
                // displaced inode, seeing `displaced_swap_id != (exp_dev, exp_ino)` immediately
                // after exchange is fundamentally ambiguous between a pre-exchange writer at
                // `target_c` and a post-exchange independent replacement `X` at `swap_c`! NEVER
                // record `on_displaced_observed(X)` and NEVER reverse-exchange `X` into `target_c`
                // — fail closed preserving `dest`, `swap_c`, backup, and WAL!
                if displaced_swap_id != (exp_dev, exp_ino) {
                    let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                        Ok(()) => String::new(),
                        Err(se) => format!("; AND directory fsync failed ({se})"),
                    };
                    bail!(
                        "post-exchange displaced swap {} holds unverified inode {displaced_swap_id:?} != expected preimage {:?} for {}; refusing unverified observation or reverse exchange (preserving both; R33 P0-01){sync_note}",
                        swap_path_full.display(),
                        (exp_dev, exp_ino),
                        dest.display()
                    );
                }
                // R32 P0-01: Durably persist the pinned displaced inode identity (`== (exp_dev, exp_ino)`)
                // immediately after exchange so recovery can distinguish the genuinely displaced
                // object from any subsequent independent replacement even if verification fails or crashes!
                if let Err(obs_err) =
                    on_displaced_observed(Some(staging_id), &swap_path_full, displaced_swap_id)
                {
                    let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                        Ok(()) => String::new(),
                        Err(se) => format!("; AND directory fsync failed ({se})"),
                    };
                    return Err(obs_err).context(format!(
                        "failed persisting observed displaced inode {displaced_swap_id:?} for {} -> {} (preserving both; R32 P0-01){sync_note}",
                        dest.display(),
                        swap_path_full.display()
                    ));
                }
                #[cfg(test)]
                TEST_AFTER_EXCHANGE_BEFORE_VERIFY_HOOK.with(|cell| {
                    if let Some(cb) = cell.borrow_mut().as_mut() {
                        cb(&swap_path_full);
                    }
                });
                // R21/R22 §6.2 / R30 P1-02: Confirm `target_c` actually received our exact
                // single-link `(staging_id, staged_sha)` with two-pass confirmation hashing BEFORE
                // verifying or deleting the displaced preimage at `swap_c`! Do NOT blindly
                // re-exchange; sync the directory loudly and bail preserving BOTH `target_c` and
                // `swap_c` (combining any directory-sync error with any verification error)!
                let target_received_res = verify_dir_entry_matches_dev_ino_and_sha_inner(
                    dir_fd.as_raw_fd(),
                    &target_c,
                    Some(staging_id),
                    Some(&staged_sha),
                    MAX_DRY_MASTER_BYTES,
                    true,
                    true,
                    None,
                );
                let target_received_ours = match target_received_res {
                    Ok(DirEntryOwnership::Matches) => true,
                    Ok(_) => false,
                    Err(ver_err) => {
                        if let Err(sync_err) = fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                            return Err(ver_err).context(format!(
                                "post-exchange destination verification failed for {} AND directory fsync failed ({sync_err}; preserved {}) (R30 P1-02)",
                                dest.display(),
                                parent.join(&swap_name).display()
                            ));
                        }
                        return Err(ver_err).context(format!(
                            "post-exchange destination verification failed for {} (preserved {}) (R30 P1-02)",
                            dest.display(),
                            parent.join(&swap_name).display()
                        ));
                    }
                };
                if !target_received_ours {
                    fsync_dir_fd_strict(dir_fd.as_raw_fd()).with_context(|| {
                        format!(
                            "destination {} did not hold expected staged inode/content after exchange AND directory fsync failed (preserved {})",
                            dest.display(),
                            parent.join(&swap_name).display()
                        )
                    })?;
                    bail!(
                        "destination {} does not hold expected staged inode/content after atomic exchange; preserved displaced object at {} without displacing current destination (R22 §6.2 / R30 P1-02)",
                        dest.display(),
                        parent.join(&swap_name).display()
                    );
                }
                let mut busy_reason: Option<&'static str> = None;
                if let Some(exp_sha) = expected_preimage_sha256 {
                    // R26 §3.1: Log durable `ExchangeDisplacedVerified` via `pre_commit_gate`
                    // strictly AFTER `swap_c` is verified to match `(exp_dev, exp_ino, exp_sha)`
                    // and strictly BEFORE `swap_c -> swap_c.iso` vacates `swap_path`!
                    let swap_full_for_gate = parent.join(&swap_name);
                    let gate_logged = std::cell::Cell::new(false);
                    let gate_cb = std::cell::RefCell::new(&mut before_verified_displaced_unlink);
                    let pre_unlink_gate = || -> Result<bool> {
                        if !gate_logged.replace(true) {
                            (gate_cb.borrow_mut())(Some(staging_id), &swap_full_for_gate)?;
                        }
                        Ok(true)
                    };
                    // Verify + unlink displaced `swap_c` while holding open FD + exclusive FD guard (`R10-02`)!
                    let outcome = verify_and_unlink_regular_held_fd_inner(
                        dir_fd.as_raw_fd(),
                        &swap_c,
                        None, // rescue goes to a non-replacing conflict sibling since `target_c` holds our new bytes
                        pfx,
                        Some((exp_dev, exp_ino)),
                        Some((exp_size, exp_mt, exp_mtn)),
                        exp_sha,
                        MAX_DRY_MASTER_BYTES,
                        1,
                        VerifyUnlinkHooks {
                            pre_commit_gate: Some(&pre_unlink_gate),
                            ..Default::default()
                        },
                    )?;
                    match outcome {
                        VerifyUnlinkOutcome::Unlinked => {
                            fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                            return Ok(CheckedReplaceResult::Replaced);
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
                                "concurrent open-FD edit detected on displaced preimage of {} during unlink; edit rescued to {rescued_name}{lease_note} (R10-02 / R33 P1-03)",
                                dest.display()
                            );
                        }
                        VerifyUnlinkOutcome::BusyRetryable(reason) => {
                            // R28 P0-03: Late contention AFTER `pre_commit_gate` already persisted
                            // verified-displacement disposition MUST NEVER reach reverse exchange!
                            if gate_logged.get() {
                                fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                                bail!(
                                    "retryable contention on displaced preimage at {} after verified-displacement WAL callback for {} ({reason}); refusing reverse exchange to preserve live destination and swap sibling (R28 P0-03)",
                                    swap_full_for_gate.display(),
                                    dest.display()
                                );
                            }
                            busy_reason = Some(reason);
                        }
                        VerifyUnlinkOutcome::AlreadyAbsent
                        | VerifyUnlinkOutcome::DifferentInode
                        | VerifyUnlinkOutcome::MismatchBeforeUnlink
                        | VerifyUnlinkOutcome::AbortedByGate => {
                            // R27 §3.2: If `pre_unlink_gate` ALREADY ran, we ALREADY proved our
                            // exchange displaced the genuine expected preimage (NOT an independent
                            // 3rd-party writer `C`!). If `C` replaced `swap_c` during the WAL
                            // callback's write/fsync, we MUST NEVER reverse-exchange `C` into live
                            // `target_c`! Fail closed preserving BOTH `dest` (our replacement) and
                            // `swap_c` (`C`, which recovery will preserve cleanly as a conflict).
                            if gate_logged.get() {
                                fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                                bail!(
                                    "displaced preimage at {} changed concurrently during or after verified-displacement WAL callback for {}; refusing reverse exchange to avoid installing unrelated occupant into live destination (R27 §3.2)",
                                    swap_full_for_gate.display(),
                                    dest.display()
                                );
                            }
                            // Fall through to atomic swap-back below!
                        }
                    }
                } else if verify_displaced_in_dir(&swap_c)? {
                    unlinkat_checked(dir_fd.as_raw_fd(), &swap_c, "displaced swap preimage")?;
                    fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                    return Ok(CheckedReplaceResult::Replaced);
                }
                // R32 P0-04: Revalidate that `swap_c` STILL holds our pinned `displaced_swap_id`
                // strictly BEFORE reverse exchange so an unrelated replacement installed at `swap_c`
                // after the forward exchange can NEVER be promoted into live `target_c`!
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
                            "failed re-stating displaced swap {} before reverse exchange (R32 P0-04)",
                            parent.join(&swap_name).display()
                        ));
                    }
                    #[allow(clippy::unnecessary_cast)]
                    Ok((cur_sw.st_dev as u64, cur_sw.st_ino as u64) == displaced_swap_id)
                };
                if !swap_still_pinned()? {
                    // R32 P0-01: `swap_c` is positively proven NOT to hold `displaced_swap_id`;
                    // persist durable rejection/disposition so restart recovery NEVER swaps the
                    // replacement occupant into `dest`!
                    let wal_note =
                        match before_verified_displaced_unlink(Some(staging_id), &swap_path_full) {
                            Ok(()) => String::new(),
                            Err(we) => {
                                format!("; AND failed recording verified disposition ({we:#})")
                            }
                        };
                    let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                        Ok(()) => String::new(),
                        Err(se) => format!("; AND directory fsync failed ({se})"),
                    };
                    bail!(
                        "displaced swap pathname {} no longer holds pinned displaced inode {displaced_swap_id:?} for {}; refusing reverse exchange to avoid promoting unrelated occupant into live destination (R32 P0-01 / R32 P0-04){wal_note}{sync_note}",
                        swap_path_full.display(),
                        dest.display()
                    );
                }
                // R32 P0-02: Strictly probe `target_c` BEFORE reverse exchange — NEVER fall through
                // on a stat error! Handle `ENOENT` via pinned non-replacing restore, preserve
                // `swap_c` if a 3rd writer replaced `target_c`, and fail closed on any OS error!
                let mut pre_rev_target: libc::stat = unsafe { std::mem::zeroed() };
                let pre_rev_rc = unsafe {
                    libc::fstatat(
                        dir_fd.as_raw_fd(),
                        target_c.as_ptr(),
                        &mut pre_rev_target,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                };
                if pre_rev_rc != 0 {
                    let st_err = std::io::Error::last_os_error();
                    if st_err.raw_os_error() == Some(libc::ENOENT) {
                        if !swap_still_pinned()? {
                            let wal_note = match before_verified_displaced_unlink(
                                Some(staging_id),
                                &swap_path_full,
                            ) {
                                Ok(()) => String::new(),
                                Err(we) => {
                                    format!("; AND failed recording verified disposition ({we:#})")
                                }
                            };
                            let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                                Ok(()) => String::new(),
                                Err(se) => format!("; AND directory fsync failed ({se})"),
                            };
                            bail!(
                                "target {} vanished before swap-back AND displaced swap {} no longer holds pinned displaced inode {displaced_swap_id:?}; refusing unverified promotion (R32 P0-01 / P0-04){wal_note}{sync_note}",
                                dest.display(),
                                swap_path_full.display()
                            );
                        }
                        if let Err(restore_err) = atomic_rename_noreplace_in_dir_fd(
                            dir_fd.as_raw_fd(),
                            &swap_c,
                            &target_c,
                        ) {
                            let keep_name = format!(".{pfx}.conflict-preserved-{}", Uuid::new_v4());
                            let keep_c = CString::new(keep_name.as_bytes())?;
                            atomic_rename_noreplace_in_dir_fd(
                                dir_fd.as_raw_fd(),
                                &swap_c,
                                &keep_c,
                            )
                            .with_context(|| {
                                format!(
                                    "concurrent deletion during swap-back for {} failed restore ({restore_err}) and preservation (remains at {})",
                                    dest.display(),
                                    swap_path_full.display()
                                )
                            })?;
                        }
                        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                        if let Some(reason) = busy_reason {
                            bail!(
                                "retryable contention during conditional replace of {}: {reason}",
                                dest.display()
                            );
                        }
                        return Ok(CheckedReplaceResult::PreimageDrifted);
                    }
                    let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                        Ok(()) => String::new(),
                        Err(se) => format!("; AND directory fsync failed ({se})"),
                    };
                    return Err(st_err).context(format!(
                        "failed probing destination {} before reverse exchange (preserving {}; R32 P0-02){sync_note}",
                        dest.display(),
                        swap_path_full.display()
                    ));
                }
                #[allow(clippy::unnecessary_cast)]
                let cur_target_id = (pre_rev_target.st_dev as u64, pre_rev_target.st_ino as u64);
                if cur_target_id != staging_id {
                    if !swap_still_pinned()? {
                        let wal_note = match before_verified_displaced_unlink(
                            Some(staging_id),
                            &swap_path_full,
                        ) {
                            Ok(()) => String::new(),
                            Err(we) => {
                                format!("; AND failed recording verified disposition ({we:#})")
                            }
                        };
                        let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                            Ok(()) => String::new(),
                            Err(se) => format!("; AND directory fsync failed ({se})"),
                        };
                        bail!(
                            "3rd writer replaced {} AND displaced swap {} no longer holds pinned inode {displaced_swap_id:?}; refusing unverified preservation (R32 P0-01 / P0-02){wal_note}{sync_note}",
                            dest.display(),
                            swap_path_full.display()
                        );
                    }
                    let keep_name = format!(".{pfx}.conflict-preserved-{}", Uuid::new_v4());
                    let keep_c = CString::new(keep_name.as_bytes())?;
                    atomic_rename_noreplace_in_dir_fd(dir_fd.as_raw_fd(), &swap_c, &keep_c)
                        .with_context(|| {
                            format!(
                                "3rd concurrent writer replaced {} before swap-back and preservation of {} failed (R32 P0-04)",
                                dest.display(),
                                swap_path_full.display()
                            )
                        })?;
                    fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                    if let Some(reason) = busy_reason {
                        bail!(
                            "retryable contention during conditional replace of {}: {reason}",
                            dest.display()
                        );
                    }
                    return Ok(CheckedReplaceResult::PreimageDrifted);
                }
                // Actual displaced object drifted OR encountered lock/open-FD contention! Swap it
                // back atomically without ever blindly clobbering a 3rd concurrent writer!
                match atomic_exchange_in_dir_fd(dir_fd.as_raw_fd(), &swap_c, &target_c) {
                    Ok(()) => {
                        #[cfg(test)]
                        TEST_AFTER_LIVE_REVERSE_EXCHANGE_HOOK.with(|cell| {
                            if let Some(cb) = cell.borrow_mut().as_mut() {
                                cb(&swap_path_full);
                            }
                        });
                        let back_outcome = verify_and_unlink_regular_held_fd_inner(
                            dir_fd.as_raw_fd(),
                            &swap_c,
                            None,
                            pfx,
                            Some(staging_id),
                            None,
                            &staged_sha,
                            MAX_DRY_MASTER_BYTES,
                            1,
                            VerifyUnlinkHooks::default(),
                        )?;
                        match back_outcome {
                            VerifyUnlinkOutcome::Unlinked | VerifyUnlinkOutcome::AlreadyAbsent => {}
                            VerifyUnlinkOutcome::BusyRetryable(reason) => {
                                bail!(
                                    "retryable contention cleaning swapped-back staging file for {}: {reason}",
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
                                    "concurrent open-FD edit detected on swapped-back staging file for {}; rescued to {rescued_name}{lease_note} (R10-02 / R33 P1-03)",
                                    dest.display()
                                );
                            }
                            VerifyUnlinkOutcome::DifferentInode
                            | VerifyUnlinkOutcome::MismatchBeforeUnlink
                            | VerifyUnlinkOutcome::AbortedByGate => {
                                // R33 P0-02: NEVER execute a second reverse exchange over
                                // `target_c` based on a newly sampled `swap_c` occupant — an
                                // independent writer arriving at `swap_c` right after the first
                                // reverse exchange is indistinguishable from a displaced target
                                // writer! Preserve BOTH participants and fail closed loudly!
                                let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                                    Ok(()) => String::new(),
                                    Err(se) => format!("; AND directory fsync failed ({se})"),
                                };
                                bail!(
                                    "swapped-back staging file {} for {} encountered unexpected/ambiguous occupant ({back_outcome:?}); refusing second reverse exchange over live destination (preserving both; R32 P0-02 / R33 P0-02){sync_note}",
                                    swap_path_full.display(),
                                    dest.display()
                                );
                            }
                        }
                        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                        if let Some(reason) = busy_reason {
                            bail!(
                                "retryable contention during conditional replace of {}: {reason}",
                                dest.display()
                            );
                        }
                        Ok(CheckedReplaceResult::PreimageDrifted)
                    }
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                        // `target_c` was removed concurrently; restore pinned displaced object
                        // non-replacing ONLY if `swap_c` STILL holds `displaced_swap_id` (`R32 P0-04`)!
                        if !swap_still_pinned()? {
                            let wal_note = match before_verified_displaced_unlink(
                                Some(staging_id),
                                &swap_path_full,
                            ) {
                                Ok(()) => String::new(),
                                Err(we) => {
                                    format!("; AND failed recording verified disposition ({we:#})")
                                }
                            };
                            let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                                Ok(()) => String::new(),
                                Err(se) => format!("; AND directory fsync failed ({se})"),
                            };
                            bail!(
                                "target {} vanished before swap-back AND displaced swap {} no longer holds pinned displaced inode {displaced_swap_id:?}; refusing unverified promotion (R32 P0-01 / P0-04){wal_note}{sync_note}",
                                dest.display(),
                                swap_path_full.display()
                            );
                        }
                        if let Err(restore_err) = atomic_rename_noreplace_in_dir_fd(
                            dir_fd.as_raw_fd(),
                            &swap_c,
                            &target_c,
                        ) {
                            let keep_name = format!(".{pfx}.conflict-preserved-{}", Uuid::new_v4());
                            let keep_c = CString::new(keep_name.as_bytes())?;
                            atomic_rename_noreplace_in_dir_fd(
                                dir_fd.as_raw_fd(),
                                &swap_c,
                                &keep_c,
                            )
                            .with_context(|| {
                                format!(
                                    "concurrent deletion during swap-back for {} failed restore ({restore_err}) and preservation (remains at {})",
                                    dest.display(),
                                    parent.join(&swap_name).display()
                                )
                            })?;
                        }
                        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                        if let Some(reason) = busy_reason {
                            bail!(
                                "retryable contention during conditional replace of {}: {reason}",
                                dest.display()
                            );
                        }
                        Ok(CheckedReplaceResult::PreimageDrifted)
                    }
                    Err(e) => Err(e).with_context(|| {
                        format!(
                            "displaced preimage drifted and atomic swap-back failed for {}",
                            dest.display()
                        )
                    }),
                }
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                cleanup_owned_staging_in_dir_fd(
                    dir_fd.as_raw_fd(),
                    &swap_c,
                    pfx,
                    staging_id,
                    &staged_sha,
                    &format!("unused staging sibling for {}", dest.display()),
                )?;
                Ok(CheckedReplaceResult::PreimageDrifted)
            }
            Err(e) if is_unsupported_rename_err(&e) => {
                // R18/R19/R20 Finding #1/#4: NEVER blindly unlink `swap_c` AND never silently
                // discard contention/error outcomes on `Ok(PreimageDrifted)` returns!
                let cleanup_owned_swap = || -> Result<()> {
                    cleanup_owned_staging_in_dir_fd(
                        dir_fd.as_raw_fd(),
                        &swap_c,
                        pfx,
                        staging_id,
                        &staged_sha,
                        &format!("unused fallback staging sibling for {}", dest.display()),
                    )
                };
                // Filesystem without RENAME_SWAP/RENAME_EXCHANGE: first verify the destination
                // filesystem actually supports a non-replacing publish/restore primitive BEFORE
                // detaching the live destination (`R9-04` & `R10-09`)!
                if let Err(cap_err) = probe_noreplace_capability_in_dir_fd(dir_fd.as_raw_fd()) {
                    let _ = cleanup_owned_swap();
                    return Err(cap_err);
                }
                // Strict 2-phase non-replacing quarantine fallback (`renameat(target -> q)` ->
                // verify `q` -> `RENAME_EXCL`/`linkat` -> held-FD re-verify & unlink `q`!).
                let q_name = format!(".{pfx}.quarantine-{}", Uuid::new_v4());
                let q_path = parent.join(&q_name);
                if let Err(wal_err) = before_replace_wal(Some(staging_id), Some(q_path.clone())) {
                    let _ = cleanup_owned_swap();
                    return Err(wal_err);
                }
                // R21 §6.2 / R31 P1-A: Re-verify `swap_c` STILL holds our exact single-link
                // `(staging_id, staged_sha)` with two-pass confirmation hashing AFTER the fallback
                // WAL callback and BEFORE detaching `target_c -> q_c`!
                if verify_dir_entry_matches_dev_ino_and_sha_inner(
                    dir_fd.as_raw_fd(),
                    &swap_c,
                    Some(staging_id),
                    Some(&staged_sha),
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
                // R32 P0-04: Re-verify `target_c` STILL holds `(exp_dev, exp_ino)` immediately
                // after `before_replace_wal` and BEFORE detaching `target_c -> q_c` so a writer
                // that replaced `target_c` during WAL I/O is NEVER detached!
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
                // R22 §6.2: Move `target_c -> q_c` STRICTLY NON-REPLACING so an independent object
                // installed at `q_path` during `before_replace_wal` can NEVER be overwritten!
                if let Err(q_err) =
                    atomic_rename_noreplace_in_dir_fd(dir_fd.as_raw_fd(), &target_c, &q_c)
                {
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
                // R32 P0-04 / R33 P0-04: Pin the exact `(dev, ino)` of the literal quarantined
                // object at `q_c` immediately after `target_c -> q_c` and REQUIRE exact match with
                // `(exp_dev, exp_ino)`! If an unrelated occupant `X` replaced `q_c` before the
                // first probe (or a sub-microsecond writer raced `target_c`), fail closed without
                // authorizing `restore_q_by_id()` to promote `X` into vacant `target_c`!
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
                    atomic_rename_noreplace_in_dir_fd(dir_fd.as_raw_fd(), &q_c, &target_c)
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
                // R29 P1-B: Route ANY post-detach verification error through `restore_q_and_bail`
                // so a verification I/O error never strands the live destination vacant!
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
                // publication (`swap_c -> target_c`) after `verify_displaced_in_dir(&q_c)`, routing
                // both mismatch AND verification I/O errors through `restore_q_and_bail`!
                let pub_res = if q_verified {
                    let swap_still_ours = match verify_dir_entry_matches_dev_ino_and_sha_inner(
                        dir_fd.as_raw_fd(),
                        &swap_c,
                        Some(staging_id),
                        Some(&staged_sha),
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
                        &swap_c,
                        &target_c,
                    ))
                } else {
                    None
                };
                if matches!(pub_res, Some(Ok(()))) {
                    // R21 §6.2 / R28 P1-01 / R29 P1-A: Confirm `target_c` actually received
                    // single-link `(staging_id, staged_sha)` with two-pass confirmation BEFORE
                    // deleting quarantined preimage `q_c`!
                    if verify_dir_entry_matches_dev_ino_and_sha_inner(
                        dir_fd.as_raw_fd(),
                        &target_c,
                        Some(staging_id),
                        Some(&staged_sha),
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
                    // R10-02: Re-verify `q_c` AFTER the intervening `swap_c -> target_c`
                    // publication via held-FD verify+unlink! If an open-FD writer modified `q_c`
                    // during publication, preserve it non-replacing and report loudly!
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
                                let keep_name =
                                    format!(".{pfx}.conflict-preserved-{}", Uuid::new_v4());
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
                    }
                    fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                    return Ok(CheckedReplaceResult::Replaced);
                }
                // Restore `q_c` strictly by pinned `detached_q_id` non-replacing so we NEVER
                // overwrite a concurrent writer OR promote an independent replacement at `q_c`!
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
            Err(e) => {
                let staged_sha = sha256::hex_bytes(bytes);
                let _ = verify_and_unlink_regular_held_fd_inner(
                    dir_fd.as_raw_fd(),
                    &swap_c,
                    None,
                    pfx,
                    Some(staging_id),
                    None,
                    &staged_sha,
                    MAX_DRY_MASTER_BYTES,
                    1,
                    VerifyUnlinkHooks::default(),
                );
                Err(e.into())
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (
            exp_dev,
            exp_ino,
            exp_size,
            exp_mt,
            exp_mtn,
            expected_preimage_sha256,
        );
        before_replace_wal(None, None)?;
        write_atomic_file_mode(dest, bytes, mode, true)?;
        Ok(CheckedReplaceResult::Replaced)
    }
}

/// Convenience wrapper for [`replace_atomic_checked_preimage_mode_with_swap_wal`].
pub fn replace_atomic_checked_preimage_mode<F>(
    dest: &Path,
    bytes: &[u8],
    mode: u32,
    expected_stat: Option<(u64, u64, u64, i64, i64)>,
    expected_preimage_sha256: Option<&str>,
    before_replace_wal: F,
) -> Result<CheckedReplaceResult>
where
    F: FnOnce(Option<(u64, u64)>) -> Result<()>,
{
    let mut cb = Some(before_replace_wal);
    replace_atomic_checked_preimage_mode_with_swap_wal(
        dest,
        bytes,
        mode,
        expected_stat,
        expected_preimage_sha256,
        |id, _| {
            if let Some(f) = cb.take() {
                f(id)
            } else {
                Ok(())
            }
        },
    )
}

/// Read an existing regular file ONCE through `open_regular_no_follow`, returning its
/// bounded bytes, SHA-256 hex digest, Unix `(dev, ino, size, mtime, mtime_nsec)` stat
/// tuple, AND Unix permission bits (`st_mode & 0o777`) from the exact same open file
/// descriptor (`P0-03` & `R15` Blocker #2)!
#[allow(clippy::type_complexity)]
pub fn read_regular_with_stat_sha_and_mode_no_follow(
    path: &Path,
    max_bytes: u64,
) -> Result<(
    Vec<u8>,
    String,
    Option<(u64, u64, u64, i64, i64)>,
    Option<u32>,
)> {
    let file = open_regular_no_follow(path)?;
    let meta = file.metadata()?;
    if meta.len() > max_bytes {
        bail!(
            "file {} exceeds size limit ({} > {} bytes)",
            path.display(),
            meta.len(),
            max_bytes
        );
    }
    let (stat_tuple, mode_bits) = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            (
                Some((
                    meta.dev(),
                    meta.ino(),
                    meta.len(),
                    meta.mtime(),
                    meta.mtime_nsec(),
                )),
                Some(meta.permissions().mode() & 0o777),
            )
        }
        #[cfg(not(unix))]
        {
            (None, Some(0o600u32))
        }
    };
    let mut out = Vec::with_capacity(meta.len().min(64 * 1024) as usize);
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut out)?;
    if out.len() as u64 > max_bytes {
        bail!(
            "file {} grew past size limit ({} bytes) while reading",
            path.display(),
            max_bytes
        );
    }
    let sha = sha256::hex_bytes(&out);
    Ok((out, sha, stat_tuple, mode_bits))
}

/// Read an existing regular file ONCE through `open_regular_no_follow`, returning its
/// bounded bytes, SHA-256 hex digest, and Unix `(dev, ino, size, mtime, mtime_nsec)`
/// stat tuple so backup and preimage check operate on the exact same read (P0-03)!
#[allow(clippy::type_complexity)]
pub fn read_regular_with_stat_and_sha_no_follow(
    path: &Path,
    max_bytes: u64,
) -> Result<(Vec<u8>, String, Option<(u64, u64, u64, i64, i64)>)> {
    let (out, sha, stat_tuple, _) = read_regular_with_stat_sha_and_mode_no_follow(path, max_bytes)?;
    Ok((out, sha, stat_tuple))
}

/// Bounded read of a regular file without following symlinks.
pub fn read_regular_bounded_no_follow(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let file = open_regular_no_follow(path)?;
    let meta = file.metadata()?;
    if meta.len() > max_bytes {
        bail!(
            "file {} exceeds size limit ({} > {} bytes)",
            path.display(),
            meta.len(),
            max_bytes
        );
    }
    let mut out = Vec::with_capacity(meta.len().min(64 * 1024) as usize);
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut out)?;
    if out.len() as u64 > max_bytes {
        bail!(
            "file {} grew past size limit ({} bytes) while reading",
            path.display(),
            max_bytes
        );
    }
    Ok(out)
}

/// Reject any symlink at `root`, along user-owned ancestors of `root` (beneath `$HOME`),
/// or along any component of `rel` beneath `root` (P0-06 full containment walk).
pub fn ensure_no_symlink_components_under(root: &Path, rel: &Path) -> Result<PathBuf> {
    if rel.is_absolute() {
        bail!("relative path expected under {}", root.display());
    }
    ensure_root_not_symlinked(root)?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(seg) => {
                cur.push(seg);
                if let Ok(meta) = fs::symlink_metadata(&cur)
                    && meta.file_type().is_symlink()
                {
                    bail!(
                        "refusing symlink traversal at {} under {}",
                        cur.display(),
                        root.display()
                    );
                }
            }
            _ => bail!(
                "refusing non-normal path component in {} under {}",
                rel.display(),
                root.display()
            ),
        }
    }
    Ok(cur)
}

/// Validate that `root` itself (and every existing component between `$HOME` and `root`,
/// when `root` resides under `$HOME`) is NOT a symlink (P0-06).
pub fn ensure_root_not_symlinked(root: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(root)
        && meta.file_type().is_symlink()
    {
        bail!("refusing symlink destination root {}", root.display());
    }
    if let Some(home) = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        && let Ok(rel_from_home) = root.strip_prefix(&home)
    {
        let mut cur = home;
        for comp in rel_from_home.components() {
            if let std::path::Component::Normal(seg) = comp {
                cur.push(seg);
                if let Ok(meta) = fs::symlink_metadata(&cur)
                    && meta.file_type().is_symlink()
                {
                    bail!(
                        "refusing symlinked ancestor {} on path to {}",
                        cur.display(),
                        root.display()
                    );
                }
            }
        }
    }
    Ok(())
}

/// Write a new file with `0600` (or custom mode) atomically via descriptor-relative
/// `openat` + `fsync` + either no-replace (`linkat` + `unlinkat`) or overwrite (`renameat`)
/// strictly inside a verified `O_NOFOLLOW` parent directory FD (P0-06).
pub fn write_atomic_file_mode(path: &Path, bytes: &[u8], mode: u32, replace: bool) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid target filename {}", path.display()))?;

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let dir_fd = open_dir_fd_contained(parent, Some(0o700), false)?;
        let target_c = CString::new(fname.as_bytes())
            .with_context(|| format!("NUL byte in filename {}", path.display()))?;

        // Never overwrite an existing symlink at the leaf!
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let stat_rc = unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                target_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if stat_rc == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
            bail!(
                "refusing to overwrite symlink at destination {}",
                path.display()
            );
        }

        let pfx = short_sibling_prefix(fname);
        let tmp_name = format!(".{pfx}.tmp-{}", Uuid::new_v4());
        let tmp_c = CString::new(tmp_name.as_bytes())?;
        let tmp_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                tmp_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode as libc::c_uint,
            )
        };
        if tmp_raw < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed to create temp file under {}", parent.display()));
        }
        let mut f = unsafe { File::from_raw_fd(tmp_raw) };
        let staged_sha = sha256::hex_bytes(bytes);
        let staging_id = match f
            .write_all(bytes)
            .and_then(|()| fchmod_exact_unix(&f, mode))
            .and_then(|()| f.sync_all())
            .and_then(|()| f.metadata())
        {
            Ok(meta) => (meta.dev(), meta.ino()),
            Err(e) => {
                let _ = unlink_still_open_staging_if_same_inode(
                    dir_fd.as_raw_fd(),
                    &tmp_c,
                    &f,
                    "atomic write temp",
                );
                drop(f);
                return Err(e.into());
            }
        };
        drop(f);

        if replace {
            let rc = unsafe {
                libc::renameat(
                    dir_fd.as_raw_fd(),
                    tmp_c.as_ptr(),
                    dir_fd.as_raw_fd(),
                    target_c.as_ptr(),
                )
            };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                let _ = cleanup_owned_staging_in_dir_fd(
                    dir_fd.as_raw_fd(),
                    &tmp_c,
                    pfx,
                    staging_id,
                    &staged_sha,
                    "atomic write temp",
                );
                return Err(err.into());
            }
        } else {
            let rc = unsafe {
                libc::linkat(
                    dir_fd.as_raw_fd(),
                    tmp_c.as_ptr(),
                    dir_fd.as_raw_fd(),
                    target_c.as_ptr(),
                    0,
                )
            };
            let link_err = if rc < 0 {
                Some(std::io::Error::last_os_error())
            } else {
                None
            };
            if let Some(err) = link_err {
                let _ = cleanup_owned_staging_in_dir_fd(
                    dir_fd.as_raw_fd(),
                    &tmp_c,
                    pfx,
                    staging_id,
                    &staged_sha,
                    "atomic write temp",
                );
                return Err(err).with_context(|| {
                    format!(
                        "refusing to overwrite existing destination {}",
                        path.display()
                    )
                });
            }
            cleanup_post_linkat_staging_in_dir_fd(
                dir_fd.as_raw_fd(),
                &tmp_c,
                &target_c,
                pfx,
                staging_id,
                &staged_sha,
                "atomic write temp",
            )?;
        }
        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let _ = mode;
        fs::create_dir_all(parent)?;
        let tmp = parent.join(format!(".{fname}.tmp-{}", Uuid::new_v4()));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("failed to create temp file {}", tmp.display()))?;
        if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        drop(f);
        if replace {
            if let Err(e) = fs::rename(&tmp, path) {
                let _ = fs::remove_file(&tmp);
                return Err(e.into());
            }
        } else if let Err(e) = fs::hard_link(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(e).with_context(|| {
                format!(
                    "refusing to overwrite existing destination {}",
                    path.display()
                )
            });
        } else {
            let _ = fs::remove_file(&tmp);
        }
        fsync_dir_strict(parent)?;
        Ok(())
    }
}

pub fn fsync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

pub fn fsync_dir_strict(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = open_dir_fd_contained(dir, None, false)?;
        fsync_dir_fd_strict(fd.as_raw_fd())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        #[cfg(test)]
        if TEST_FSYNC_DIR_FAIL_ONCE.replace(false) {
            return Err(std::io::Error::other(
                "failed to fsync directory (injected R24 §8.2 #8 EIO)",
            )
            .into());
        }
        // Windows requires `FILE_FLAG_BACKUP_SEMANTICS` (0x0200_0000) to open a directory handle.
        // R26 §3.8: Propagate `d.sync_all()?` failures loudly (never swallowing `PermissionDenied`).
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let d = fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(dir)?;
        d.sync_all()?;
        Ok(())
    }
    #[cfg(all(not(unix), not(windows)))]
    {
        #[cfg(test)]
        if TEST_FSYNC_DIR_FAIL_ONCE.replace(false) {
            return Err(std::io::Error::other(
                "failed to fsync directory (injected R24 §8.2 #8 EIO)",
            )
            .into());
        }
        let d = File::open(dir)?;
        d.sync_all()?;
        Ok(())
    }
}

/// Re-read a staged file with `O_NOFOLLOW` and verify its exact SHA-256 digest against the
/// authenticated manifest before installing it (closing staged-file TOCTOU — P0-06).
pub fn read_verified_staged_member(
    staged_path: &Path,
    expected_sha256: &str,
    max_bytes: u64,
) -> Result<Vec<u8>> {
    let bytes = read_regular_bounded_no_follow(staged_path, max_bytes)?;
    let actual = sha256::hex_bytes(&bytes);
    if !actual.eq_ignore_ascii_case(expected_sha256) {
        bail!(
            "staged member integrity mismatch for {}: expected {}, got {}",
            staged_path.display(),
            expected_sha256,
            actual
        );
    }
    Ok(bytes)
}

/// Stream-copy a staged Dry Master into `dest` using descriptor-relative `openat(O_EXCL|O_NOFOLLOW)`
/// while simultaneously hashing every byte against `expected_sha256`, and publish strictly with
/// immutable no-replace semantics (`linkat` + `unlinkat`) + strict directory fsync (P0-06 & P0-08).
///
/// Returns `Ok(true)` if published cleanly, or `Ok(false)` ONLY when `dest` already existed
/// (`EEXIST`) so the caller can inspect existing digest or choose a collision-free suffix!
pub fn copy_file_atomic_no_replace_verified_0600(
    src: &Path,
    dest: &Path,
    expected_sha256: &str,
) -> Result<bool> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = dest
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid destination filename {}", dest.display()))?;

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let dir_fd = open_dir_fd_contained(parent, Some(0o700), false)?;
        let target_c = CString::new(fname.as_bytes())?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let stat_rc = unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                target_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if stat_rc == 0 {
            if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
                bail!(
                    "refusing to write vault snapshot over symlink {}",
                    dest.display()
                );
            }
            return Ok(false);
        }

        let pfx = short_sibling_prefix(fname);
        let tmp_name = format!(".snap.tmp-{}", Uuid::new_v4());
        let tmp_c = CString::new(tmp_name.as_bytes())?;
        let tmp_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                tmp_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if tmp_raw < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!("failed to create snapshot temp under {}", parent.display())
            });
        }
        let mut w = unsafe { File::from_raw_fd(tmp_raw) };
        let copy_res = (|| -> Result<(u64, u64)> {
            let mut r = open_regular_no_follow(src)?;
            let mut hasher = Sha256Hasher::new();
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = r.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                w.write_all(&buf[..n])?;
            }
            w.sync_all()?;
            let actual = hasher.finalize();
            if !actual.eq_ignore_ascii_case(expected_sha256) {
                bail!(
                    "staged Dry Master integrity mismatch for {}: expected {}, got {}",
                    src.display(),
                    expected_sha256,
                    actual
                );
            }
            let meta = w.metadata()?;
            Ok((meta.dev(), meta.ino()))
        })();
        let staging_id = match copy_res {
            Ok(id) => {
                drop(w);
                id
            }
            Err(e) => {
                let _ = unlink_still_open_staging_if_same_inode(
                    dir_fd.as_raw_fd(),
                    &tmp_c,
                    &w,
                    "snapshot staging temp",
                );
                drop(w);
                return Err(e);
            }
        };

        let rc = unsafe {
            libc::linkat(
                dir_fd.as_raw_fd(),
                tmp_c.as_ptr(),
                dir_fd.as_raw_fd(),
                target_c.as_ptr(),
                0,
            )
        };
        let link_err = if rc < 0 {
            Some(std::io::Error::last_os_error())
        } else {
            None
        };
        if let Some(err) = link_err {
            let unlink_res = cleanup_owned_staging_in_dir_fd(
                dir_fd.as_raw_fd(),
                &tmp_c,
                pfx,
                staging_id,
                expected_sha256,
                "snapshot staging temp",
            );
            if err.raw_os_error() == Some(libc::EEXIST) {
                unlink_res?;
                return Ok(false);
            }
            return Err(err).with_context(|| {
                format!("failed to publish immutable snapshot {}", dest.display())
            });
        }
        cleanup_post_linkat_staging_in_dir_fd(
            dir_fd.as_raw_fd(),
            &tmp_c,
            &target_c,
            pfx,
            staging_id,
            expected_sha256,
            "snapshot staging temp",
        )?;
        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
        Ok(true)
    }

    #[cfg(not(unix))]
    {
        let _ = fname;
        fs::create_dir_all(parent)?;
        if dest.exists() {
            return Ok(false);
        }
        let tmp = parent.join(format!(".snap.tmp-{}", Uuid::new_v4()));
        let copy_res = (|| -> Result<()> {
            let mut r = open_regular_no_follow(src)?;
            let mut w = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            let mut hasher = Sha256Hasher::new();
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = r.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                w.write_all(&buf[..n])?;
            }
            w.sync_all()?;
            let actual = hasher.finalize();
            if !actual.eq_ignore_ascii_case(expected_sha256) {
                bail!("staged Dry Master integrity mismatch");
            }
            Ok(())
        })();
        if let Err(e) = copy_res {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        match fs::hard_link(&tmp, dest) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp);
                fsync_dir_strict(parent)?;
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp);
                Ok(false)
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                Err(e.into())
            }
        }
    }
}

/// Stream-copy a staged Dry Master into `dest` via descriptor-relative `openat(O_EXCL|O_NOFOLLOW)`
/// verifying every byte against `expected_sha256`, capture the staging file's exact `(dev, ino)`,
/// invoke `before_publish(Some((dev, ino)))` BEFORE `linkat` (closing BOTH P0-02 crash-before-Published
/// AND P0-08 false-ownership windows!), then publish strictly no-replace via `linkat` + `fsync_dir`.
pub fn copy_file_atomic_no_replace_verified_0600_with_wal<F>(
    src: &Path,
    dest: &Path,
    expected_sha256: &str,
    before_publish: F,
) -> Result<Option<(u64, u64)>>
where
    F: FnOnce(Option<(u64, u64)>) -> Result<()>,
{
    copy_file_atomic_no_replace_verified_0600_with_staging_wal(
        src,
        dest,
        expected_sha256,
        |id, _| before_publish(id),
    )
}

/// Variant of [`copy_file_atomic_no_replace_verified_0600_with_wal`] that also journals the
/// private staging temp pathname BEFORE `linkat` so a crash between `linkat(tmp -> dest)` and
/// `unlinkat(tmp)` (`st_nlink == 2`) can cleanly unlink the leftover staging link on restart
/// (`R10-01`).
pub(crate) fn copy_file_atomic_no_replace_verified_0600_with_staging_wal<F>(
    src: &Path,
    dest: &Path,
    expected_sha256: &str,
    before_publish: F,
) -> Result<Option<(u64, u64)>>
where
    F: FnOnce(Option<(u64, u64)>, Option<PathBuf>) -> Result<()>,
{
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = dest
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid destination filename {}", dest.display()))?;

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let dir_fd = open_dir_fd_contained(parent, Some(0o700), false)?;
        let target_c = CString::new(fname.as_bytes())?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let stat_rc = unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                target_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if stat_rc == 0 {
            if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
                bail!(
                    "refusing to write vault snapshot over symlink {}",
                    dest.display()
                );
            }
            return Ok(None);
        }

        let pfx = short_sibling_prefix(fname);
        let tmp_name = format!(".snap.tmp-{}", Uuid::new_v4());
        let tmp_path = parent.join(&tmp_name);
        let tmp_c = CString::new(tmp_name.as_bytes())?;
        let tmp_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                tmp_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if tmp_raw < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!("failed to create snapshot temp under {}", parent.display())
            });
        }
        let mut w = unsafe { File::from_raw_fd(tmp_raw) };
        let copy_res = (|| -> Result<(u64, u64)> {
            let mut r = open_regular_no_follow(src)?;
            let mut hasher = Sha256Hasher::new();
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = r.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                w.write_all(&buf[..n])?;
            }
            w.sync_all()?;
            let actual = hasher.finalize();
            if !actual.eq_ignore_ascii_case(expected_sha256) {
                bail!(
                    "staged Dry Master integrity mismatch for {}: expected {}, got {}",
                    src.display(),
                    expected_sha256,
                    actual
                );
            }
            let meta = w.metadata()?;
            Ok((meta.dev(), meta.ino()))
        })();
        let staging_id = match copy_res {
            Ok(id) => {
                drop(w);
                id
            }
            Err(e) => {
                let _ = unlink_still_open_staging_if_same_inode(
                    dir_fd.as_raw_fd(),
                    &tmp_c,
                    &w,
                    "snapshot staging temp",
                );
                drop(w);
                return Err(e);
            }
        };

        if let Err(e) = before_publish(Some(staging_id), Some(tmp_path)) {
            let _ = cleanup_owned_staging_in_dir_fd(
                dir_fd.as_raw_fd(),
                &tmp_c,
                pfx,
                staging_id,
                expected_sha256,
                "snapshot staging temp",
            );
            return Err(e);
        }
        if verify_dir_entry_matches_dev_ino_and_sha_inner(
            dir_fd.as_raw_fd(),
            &tmp_c,
            Some(staging_id),
            Some(expected_sha256),
            MAX_DRY_MASTER_BYTES,
            true,
            false,
            None,
        )? != DirEntryOwnership::Matches
        {
            bail!(
                "snapshot staging temp for {} was modified or replaced concurrently during WAL callback; refusing to publish (R21 §6.2)",
                dest.display()
            );
        }

        let rc = unsafe {
            libc::linkat(
                dir_fd.as_raw_fd(),
                tmp_c.as_ptr(),
                dir_fd.as_raw_fd(),
                target_c.as_ptr(),
                0,
            )
        };
        let link_err = if rc < 0 {
            Some(std::io::Error::last_os_error())
        } else {
            None
        };
        if let Some(err) = link_err {
            let unlink_res = cleanup_owned_staging_in_dir_fd(
                dir_fd.as_raw_fd(),
                &tmp_c,
                pfx,
                staging_id,
                expected_sha256,
                "snapshot staging temp",
            );
            if err.raw_os_error() == Some(libc::EEXIST) {
                unlink_res?;
                return Ok(None);
            }
            return Err(err).with_context(|| {
                format!("failed to publish immutable snapshot {}", dest.display())
            });
        }
        let mut pub_st: libc::stat = unsafe { std::mem::zeroed() };
        #[allow(clippy::unnecessary_cast)]
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                target_c.as_ptr(),
                &mut pub_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
            || (pub_st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || (pub_st.st_dev as u64, pub_st.st_ino as u64) != staging_id
        {
            bail!(
                "published snapshot {} does not hold expected staged inode after linkat (R21 §6.2)",
                dest.display()
            );
        }
        cleanup_post_linkat_staging_in_dir_fd(
            dir_fd.as_raw_fd(),
            &tmp_c,
            &target_c,
            pfx,
            staging_id,
            expected_sha256,
            "snapshot staging temp",
        )?;
        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
        Ok(Some(staging_id))
    }

    #[cfg(not(unix))]
    {
        let _ = (parent, fname);
        before_publish(None, None)?;
        if copy_file_atomic_no_replace_verified_0600(src, dest, expected_sha256)? {
            Ok(Some((0, 0)))
        } else {
            Ok(None)
        }
    }
}

/// Atomically publish a skill symlink with pre-publication `(dev, ino)` AND staging pathname
/// WAL proof via temp `symlinkat` -> `fstatat(AT_SYMLINK_NOFOLLOW)` -> `before_publish` WAL ->
/// no-replace `linkat` + paired identity verification + `unlinkat` + `fsync_dir` (`P0-02`,
/// `P0-08`, `R22`/`R23` §2.4).
#[cfg(unix)]
pub fn symlink_in_dir_fd_with_wal<F>(
    target: &Path,
    link_path: &Path,
    before_publish: F,
) -> Result<Option<(u64, u64)>>
where
    F: FnOnce(Option<(u64, u64)>, Option<PathBuf>) -> Result<()>,
{
    symlink_in_dir_fd_with_wal_inner(target, link_path, before_publish, None)
}

#[cfg(unix)]
fn symlink_in_dir_fd_with_wal_inner<F>(
    target: &Path,
    link_path: &Path,
    before_publish: F,
    post_link_hook: Option<&dyn Fn()>,
) -> Result<Option<(u64, u64)>>
where
    F: FnOnce(Option<(u64, u64)>, Option<PathBuf>) -> Result<()>,
{
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::AsRawFd;

    let parent = link_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = link_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid symlink filename {}", link_path.display()))?;

    let dir_fd = open_dir_fd_contained(parent, Some(0o700), false)?;
    let target_c = CString::new(target.as_os_str().as_bytes())?;
    let leaf_c = CString::new(fname.as_bytes())?;

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            leaf_c.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
    {
        return Ok(None);
    }

    let tmp_name = format!(".link.tmp-{}", Uuid::new_v4());
    let tmp_path = parent.join(&tmp_name);
    let tmp_c = CString::new(tmp_name.as_bytes())?;
    let mk_rc = unsafe { libc::symlinkat(target_c.as_ptr(), dir_fd.as_raw_fd(), tmp_c.as_ptr()) };
    if mk_rc < 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "failed to create temp skill symlink under {}",
                parent.display()
            )
        });
    }
    let mut tmp_st: libc::stat = unsafe { std::mem::zeroed() };
    let st_rc = unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            tmp_c.as_ptr(),
            &mut tmp_st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if st_rc < 0 {
        let err = std::io::Error::last_os_error();
        // R22 §2.4: Do NOT invoke blind `unlinkat` when `fstatat` failed without establishing
        // ownership of `tmp_c`!
        return Err(err).with_context(|| {
            format!(
                "failed to stat created temp skill symlink under {} (preserving entry without unverified unlink)",
                parent.display()
            )
        });
    }
    #[allow(clippy::unnecessary_cast)]
    let staging_id = (tmp_st.st_dev as u64, tmp_st.st_ino as u64);

    // R21/R23 §2.4: Only unlink `tmp_c` when `fstatat(NOFOLLOW)` confirms it STILL holds our exact
    // symlink `staging_id` at `st_nlink == 1` OR as a verified 2-link pair with `leaf_c`!
    let cleanup_owned_symlink_staging = || -> Result<()> {
        let mut cur_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                tmp_c.as_ptr(),
                &mut cur_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(());
            }
            return Err(err).context("failed to verify symlink staging before cleanup");
        }
        #[allow(clippy::unnecessary_cast)]
        if (cur_st.st_mode & libc::S_IFMT) == libc::S_IFLNK
            && (cur_st.st_dev as u64, cur_st.st_ino as u64) == staging_id
        {
            #[allow(clippy::unnecessary_cast)]
            let nlink = cur_st.st_nlink as u64;
            if nlink == 1
                || (nlink == 2
                    && bracketed_same_inode_nlink_check_strict(
                        dir_fd.as_raw_fd(),
                        &tmp_c,
                        &leaf_c,
                        true,
                        Some(staging_id),
                        Some(2),
                        2,
                    )?
                    .is_some())
            {
                unlinkat_checked(dir_fd.as_raw_fd(), &tmp_c, "symlink staging temp")?;
            }
        }
        Ok(())
    };

    if let Err(e) = before_publish(Some(staging_id), Some(tmp_path)) {
        let _ = cleanup_owned_symlink_staging();
        return Err(e);
    }

    // R21 §6.2: Re-verify `tmp_c` still holds our exact symlink `staging_id` after `before_publish`!
    let mut pre_link_st: libc::stat = unsafe { std::mem::zeroed() };
    #[allow(clippy::unnecessary_cast)]
    if unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            tmp_c.as_ptr(),
            &mut pre_link_st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
        || (pre_link_st.st_mode & libc::S_IFMT) != libc::S_IFLNK
        || (pre_link_st.st_dev as u64, pre_link_st.st_ino as u64) != staging_id
        || (pre_link_st.st_nlink as u64) != 1
    {
        bail!(
            "skill symlink staging temp for {} changed concurrently during WAL callback; refusing to publish (R21 §6.2)",
            link_path.display()
        );
    }

    let link_rc = unsafe {
        libc::linkat(
            dir_fd.as_raw_fd(),
            tmp_c.as_ptr(),
            dir_fd.as_raw_fd(),
            leaf_c.as_ptr(),
            0,
        )
    };
    let link_err = if link_rc < 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    if let Some(err) = link_err {
        let unlink_res = cleanup_owned_symlink_staging();
        if err.raw_os_error() == Some(libc::EEXIST) {
            unlink_res?;
            return Ok(None);
        }
        return Err(err).with_context(|| {
            format!(
                "failed to publish skill symlink {} -> {}",
                link_path.display(),
                target.display()
            )
        });
    }
    let mut pub_st: libc::stat = unsafe { std::mem::zeroed() };
    #[allow(clippy::unnecessary_cast)]
    if unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            leaf_c.as_ptr(),
            &mut pub_st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
        || (pub_st.st_mode & libc::S_IFMT) != libc::S_IFLNK
        || (pub_st.st_dev as u64, pub_st.st_ino as u64) != staging_id
    {
        // R22/R23 §2.4: Ownership-verified cleanup of `tmp_c` before bailing (and if `leaf_c`
        // suffered `EIO` leaving `nlink == 2`, the journaled `staging_path` ensures recovery
        // cleans up `tmp_c` cleanly on restart!).
        let _ = cleanup_owned_symlink_staging();
        bail!(
            "published skill symlink {} does not hold expected staged inode after linkat (R21/R22/R23 §2.4/§6.2)",
            link_path.display()
        );
    }
    if let Some(hook) = post_link_hook {
        hook();
    }
    if bracketed_same_inode_nlink_check_strict(
        dir_fd.as_raw_fd(),
        &tmp_c,
        &leaf_c,
        true,
        Some(staging_id),
        Some(2),
        2,
    )?
    .is_some()
    {
        unlinkat_checked(dir_fd.as_raw_fd(), &tmp_c, "symlink staging temp")?;
    } else {
        let _ = cleanup_owned_symlink_staging();
        bail!(
            "skill symlink {} lost paired identity with staging temp before cleanup; refusing false success (R23 §2.4)",
            link_path.display()
        );
    }
    fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
    Ok(Some(staging_id))
}

/// Ownership-verified cleanup of a leftover `.link.tmp-*` skill symlink staging alias during
/// transaction recovery (`R23` §2.4): ONLY unlinks when `staging_path` is a `.link.tmp-*` symlink
/// matching `expected_dev_ino` (at `nlink == 1` OR paired `nlink == 2` with `link_path`).
pub(crate) fn unlink_owned_symlink_staging_if_present(
    staging_path: &Path,
    link_path: &Path,
    expected_dev_ino: (u64, u64),
) -> Result<bool> {
    let fname = staging_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            anyhow!(
                "invalid symlink staging filename {}",
                staging_path.display()
            )
        })?;
    if !fname.starts_with(".link.tmp-") {
        bail!(
            "refusing non-staging symlink path {} in symlink staging cleanup",
            staging_path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::AsRawFd;
        let parent = staging_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let dir_fd = match open_dir_fd_contained(parent, None, false) {
            Ok(fd) => fd,
            Err(e) if is_anyhow_enoent(&e) => return Ok(false),
            Err(e) => return Err(e),
        };
        let tmp_c = CString::new(fname.as_bytes())?;
        let mut cur_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                tmp_c.as_ptr(),
                &mut cur_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(false);
            }
            return Err(err).context("failed to stat symlink staging during recovery");
        }
        #[allow(clippy::unnecessary_cast)]
        if (cur_st.st_mode & libc::S_IFMT) != libc::S_IFLNK
            || (cur_st.st_dev as u64, cur_st.st_ino as u64) != expected_dev_ino
        {
            return Ok(false);
        }
        #[allow(clippy::unnecessary_cast)]
        let nlink = cur_st.st_nlink as u64;
        if nlink == 1 {
            unlinkat_checked(dir_fd.as_raw_fd(), &tmp_c, "symlink staging temp")?;
            fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
            return Ok(true);
        }
        if nlink == 2
            && link_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                == parent
            && let Some(lname) = link_path.file_name().and_then(|n| n.to_str())
        {
            let leaf_c = CString::new(lname.as_bytes())?;
            if bracketed_same_inode_nlink_check_strict(
                dir_fd.as_raw_fd(),
                &tmp_c,
                &leaf_c,
                true,
                Some(expected_dev_ino),
                Some(2),
                2,
            )?
            .is_some()
            {
                unlinkat_checked(dir_fd.as_raw_fd(), &tmp_c, "symlink staging temp")?;
                fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                return Ok(true);
            }
        }
        bail!(
            "skill symlink staging alias {} holds our inode with unsafe link count ({nlink}); refusing ambiguous cleanup (R23 §2.4)",
            staging_path.display()
        );
    }
    #[cfg(not(unix))]
    {
        let _ = (link_path, expected_dev_ino);
        Ok(false)
    }
}

/// Shared exact JSONL encoded-row stream validator (P1-03 & P1-36):
/// Reads line-by-line from `reader`, counting exact raw encoded bytes (INCLUDING `\n`)
/// against `max_line_bytes` (8 MiB), cumulative bytes against `max_total_bytes`, and
/// total row count against `max_rows` (200,000), optionally accumulating SHA-256 over the
/// exact consumed byte stream so sender (`pack.rs`) and receiver (`unpack.rs`) agree to
/// the exact byte!
pub fn stream_validate_jsonl_reader<R, F>(
    reader: &mut std::io::BufReader<R>,
    artifact_label: &str,
    max_total_bytes: u64,
    max_line_bytes: usize,
    max_rows: usize,
    mut hasher: Option<&mut Sha256Hasher>,
    mut on_row: F,
) -> Result<(usize, u64)>
where
    R: Read,
    F: FnMut(usize, &str) -> Result<()>,
{
    use std::io::BufRead as _;
    let mut buf = Vec::new();
    let mut row_num = 0usize;
    let mut total_stream_bytes = 0u64;
    loop {
        buf.clear();
        let mut total = 0usize;
        let mut saw_any = false;
        loop {
            let avail = reader.fill_buf()?;
            if avail.is_empty() {
                break;
            }
            saw_any = true;
            if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                total = total.saturating_add(take);
                total_stream_bytes = total_stream_bytes.saturating_add(take as u64);
                if total_stream_bytes > max_total_bytes {
                    bail!(
                        "JSONL ledger `{}` exceeds hard byte limit ({} > {} bytes)",
                        artifact_label,
                        total_stream_bytes,
                        max_total_bytes
                    );
                }
                if total > max_line_bytes {
                    bail!(
                        "JSONL row {}:{} exceeds hard encoded line limit ({} > {} bytes)",
                        artifact_label,
                        row_num + 1,
                        total,
                        max_line_bytes
                    );
                }
                if let Some(h) = hasher.as_deref_mut() {
                    h.update(&avail[..take]);
                }
                buf.extend_from_slice(&avail[..take]);
                reader.consume(take);
                break;
            } else {
                let n = avail.len();
                total = total.saturating_add(n);
                total_stream_bytes = total_stream_bytes.saturating_add(n as u64);
                if total_stream_bytes > max_total_bytes {
                    bail!(
                        "JSONL ledger `{}` exceeds hard byte limit ({} > {} bytes)",
                        artifact_label,
                        total_stream_bytes,
                        max_total_bytes
                    );
                }
                if total > max_line_bytes {
                    bail!(
                        "JSONL row {}:{} exceeds hard encoded line limit ({} > {} bytes)",
                        artifact_label,
                        row_num + 1,
                        total,
                        max_line_bytes
                    );
                }
                if let Some(h) = hasher.as_deref_mut() {
                    h.update(avail);
                }
                buf.extend_from_slice(avail);
                reader.consume(n);
            }
        }
        if !saw_any {
            break;
        }
        row_num += 1;
        if row_num > max_rows {
            bail!(
                "JSONL ledger `{}` exceeds hard row limit ({max_rows} rows)",
                artifact_label
            );
        }
        let line_str = std::str::from_utf8(&buf).with_context(|| {
            format!("non-UTF-8 content at JSONL row {artifact_label}:{row_num}")
        })?;
        on_row(row_num, line_str)?;
    }
    Ok((row_num, total_stream_bytes))
}

pub(crate) type UnixFileStatTuple = (u64, u64, u64, i64, i64);

/// Stream-hash an existing regular file strictly through `open_regular_no_follow` with O(1) RAM
/// (64 KiB stack buffer, never buffering file contents into heap!) up to `max_bytes`, returning
/// `(sha256, unix_stat_tuple)` so large state files (`baselines.json` up to 128 MiB) and Dry Masters
/// (up to 2 GiB) can be classified and verified without arbitrary 64 MiB cutoffs (`R9-01` & `R9-02`).
pub(crate) fn stat_and_hash_regular_file_no_follow(
    path: &Path,
    max_bytes: u64,
) -> Result<(String, Option<UnixFileStatTuple>)> {
    let mut file = open_regular_no_follow(path)?;
    let meta = file
        .metadata()
        .with_context(|| format!("failed to fstat {}", path.display()))?;
    if meta.len() > max_bytes {
        bail!(
            "file {} ({} bytes) exceeds verification limit ({max_bytes} bytes)",
            path.display(),
            meta.len()
        );
    }
    #[cfg(unix)]
    let stat_tuple = {
        use std::os::unix::fs::MetadataExt;
        Some((
            meta.dev(),
            meta.ino(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec(),
        ))
    };
    #[cfg(not(unix))]
    let stat_tuple = None;

    let mut hasher = Sha256Hasher::new();
    let mut buf = [0u8; STREAM_BUF_BYTES];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            bail!(
                "file {} grew past verification limit ({max_bytes} bytes) while hashing",
                path.display()
            );
        }
        hasher.update(&buf[..n]);
    }
    Ok((hasher.finalize(), stat_tuple))
}

/// Stable descriptor + pathname-identity streaming hash for retirement postconditions (`R17`
/// Blocker #1): opens `path` inside a verified `O_NOFOLLOW` parent `dir_fd`, captures pre-hash
/// `fstat`, streams SHA-256, and IMMEDIATELY AFTER streaming re-verifies BOTH:
/// 1. `fstat(fd)` matches pre-hash `(dev, ino, size, mtime, mtime_nsec, ctime, ctime_nsec)`
///    (proving the open inode was not modified while hashing); AND
/// 2. `fstatat(dir_fd, leaf_c, AT_SYMLINK_NOFOLLOW)` still resolves to a regular file with the
///    EXACT same `(dev, ino)` (proving a failed publication `B` was not renamed back over `path`
///    during the hash of `C`!).
pub(crate) type NonUnixFileMeta = (u64, Option<std::time::SystemTime>);

pub(crate) fn stat_and_hash_regular_file_stable_no_follow(
    path: &Path,
    max_bytes: u64,
) -> Result<(String, Option<UnixFileStatTuple>)> {
    let (sha, stat, _) =
        stat_and_hash_regular_file_stable_with_meta_no_follow_with_hook(path, max_bytes, None)?;
    Ok((sha, stat))
}

pub(crate) fn stat_and_hash_regular_file_stable_with_meta_no_follow(
    path: &Path,
    max_bytes: u64,
) -> Result<(String, Option<UnixFileStatTuple>, Option<NonUnixFileMeta>)> {
    stat_and_hash_regular_file_stable_with_meta_no_follow_with_hook(path, max_bytes, None)
}

#[cfg(all(test, unix))]
pub(crate) fn stat_and_hash_regular_file_stable_no_follow_with_hook(
    path: &Path,
    max_bytes: u64,
    after_first_chunk_hook: Option<&dyn Fn()>,
) -> Result<(String, Option<UnixFileStatTuple>)> {
    let (sha, stat, _) = stat_and_hash_regular_file_stable_with_meta_no_follow_with_hook(
        path,
        max_bytes,
        after_first_chunk_hook,
    )?;
    Ok((sha, stat))
}

fn stat_and_hash_regular_file_stable_with_meta_no_follow_with_hook(
    path: &Path,
    max_bytes: u64,
    after_first_chunk_hook: Option<&dyn Fn()>,
) -> Result<(String, Option<UnixFileStatTuple>, Option<NonUnixFileMeta>)> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::io::{Seek, SeekFrom};
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow!("invalid filename for stable hash {}", path.display()))?;
        let dir_fd = open_dir_fd_contained(parent, None, false)?;
        let mut orig_dir_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(dir_fd.as_raw_fd(), &mut orig_dir_st) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed to fstat parent dir of {} before stable hash",
                    path.display()
                )
            });
        }
        let leaf_c = CString::new(fname.as_bytes())?;
        let raw_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                leaf_c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if raw_fd < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed to open {} for stable hash", path.display()));
        }
        let mut file = unsafe { File::from_raw_fd(raw_fd) };
        let mut st_before: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(file.as_raw_fd(), &mut st_before) } != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed to fstat {} before stable hash", path.display()));
        }
        if (st_before.st_mode & libc::S_IFMT) != libc::S_IFREG {
            bail!(
                "refusing non-regular file {} during stable verification",
                path.display()
            );
        }
        // R27 §3.5: Enforce effective-UID ownership validation (matching `open_regular_no_follow`)
        // so foreign-owned files can never satisfy stable verification!
        let euid = unsafe { libc::geteuid() };
        if euid != 0 && st_before.st_uid != euid {
            bail!(
                "refusing file {} owned by uid {} (expected {}) during stable verification (R27 §3.5)",
                path.display(),
                st_before.st_uid,
                euid
            );
        }
        #[allow(clippy::unnecessary_cast)]
        let before_size = st_before.st_size as u64;
        if before_size > max_bytes {
            bail!(
                "file {} ({before_size} bytes) exceeds verification limit ({max_bytes} bytes)",
                path.display()
            );
        }
        let stream_pass = |f: &mut File, hook: Option<&dyn Fn()>| -> Result<(String, u64)> {
            let mut hasher = Sha256Hasher::new();
            let mut buf = [0u8; STREAM_BUF_BYTES];
            let mut total = 0u64;
            let mut hook_fired = false;
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                total = total.saturating_add(n as u64);
                if total > max_bytes {
                    bail!(
                        "file {} grew past verification limit ({max_bytes} bytes) while hashing",
                        path.display()
                    );
                }
                hasher.update(&buf[..n]);
                if !hook_fired && let Some(cb) = hook {
                    hook_fired = true;
                    cb();
                }
            }
            if !hook_fired && let Some(cb) = hook {
                cb();
            }
            Ok((hasher.finalize(), total))
        };
        let (sha1, total1) = stream_pass(&mut file, after_first_chunk_hook)?;
        // Second confirming pass for non-empty files catches same-tick overwrites of already-read
        // leading blocks (`R18` Finding #7)!
        if before_size > 0 {
            file.seek(SeekFrom::Start(0))?;
            let (sha2, total2) = stream_pass(&mut file, None)?;
            if total2 != before_size || !sha2.eq_ignore_ascii_case(&sha1) {
                bail!(
                    "file {} content drifted between confirming passes during stable verification hash (R18 Finding #7)",
                    path.display()
                );
            }
        }
        let mut st_after: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(file.as_raw_fd(), &mut st_after) } != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed to fstat {} after stable hash", path.display()));
        }
        #[allow(clippy::unnecessary_cast)]
        let fd_stable = (st_after.st_mode & libc::S_IFMT) == libc::S_IFREG
            && st_after.st_dev == st_before.st_dev
            && st_after.st_ino == st_before.st_ino
            && st_after.st_size == st_before.st_size
            && st_after.st_mtime == st_before.st_mtime
            && st_after.st_mtime_nsec == st_before.st_mtime_nsec
            && st_after.st_ctime == st_before.st_ctime
            && st_after.st_ctime_nsec == st_before.st_ctime_nsec
            && (st_after.st_nlink as u64) == (st_before.st_nlink as u64)
            && total1 == before_size;
        if !fd_stable {
            bail!(
                "file {} changed concurrently during stable verification hash (R17/R18 Blocker #1)",
                path.display()
            );
        }
        // R18 Finding #4: Re-traverse the LIVE parent directory from scratch via
        // `open_dir_fd_contained` so replacing parent directory `D -> D.old`, `D.next -> D` during
        // the hash is immediately caught!
        let fresh_dir_fd = open_dir_fd_contained(parent, None, false).with_context(|| {
            format!(
                "parent directory of {} disappeared or became invalid during stable verification hash (R18 Finding #4)",
                path.display()
            )
        })?;
        let mut fresh_dir_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fresh_dir_fd.as_raw_fd(), &mut fresh_dir_st) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed to fstat fresh parent dir of {} after stable hash",
                    path.display()
                )
            });
        }
        if fresh_dir_st.st_dev != orig_dir_st.st_dev || fresh_dir_st.st_ino != orig_dir_st.st_ino {
            bail!(
                "parent directory of {} was replaced concurrently during stable verification hash (R18 Finding #4)",
                path.display()
            );
        }
        let mut dir_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                fresh_dir_fd.as_raw_fd(),
                leaf_c.as_ptr(),
                &mut dir_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "path {} disappeared or became unreadable during stable verification hash (R17/R18 Blocker #1)",
                    path.display()
                )
            });
        }
        if (dir_st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || dir_st.st_dev != st_before.st_dev
            || dir_st.st_ino != st_before.st_ino
        {
            bail!(
                "pathname {} was replaced concurrently during stable verification hash (R17/R18 Blocker #1)",
                path.display()
            );
        }
        #[allow(clippy::unnecessary_cast)]
        let stat_tuple = Some((
            st_before.st_dev as u64,
            st_before.st_ino as u64,
            before_size,
            st_before.st_mtime as i64,
            st_before.st_mtime_nsec as i64,
        ));
        let non_unix_meta = Some((
            before_size,
            file.metadata().ok().and_then(|m| m.modified().ok()),
        ));
        Ok((sha1, stat_tuple, non_unix_meta))
    }
    #[cfg(not(unix))]
    {
        // R26 §3.5 / R27 §3.5 / R28 §2.5: Non-Unix 2-pass pathname-reopen stability verification
        // returning the verified final `(len, modified)` directly from the SAME observation!
        let hash_open_file = |file: &mut File| -> Result<(String, u64)> {
            let mut hasher = Sha256Hasher::new();
            let mut buf = [0u8; STREAM_BUF_BYTES];
            let mut total = 0u64;
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                total = total.saturating_add(n as u64);
                if total > max_bytes {
                    bail!(
                        "file {} grew past verification limit ({max_bytes} bytes) while hashing",
                        path.display()
                    );
                }
                hasher.update(&buf[..n]);
            }
            Ok((hasher.finalize(), total))
        };
        let m1 = fs::symlink_metadata(path)
            .with_context(|| format!("failed to stat {}", path.display()))?;
        if m1.file_type().is_symlink() || !m1.is_file() {
            bail!(
                "refusing non-regular file or symlink {} during stable verification",
                path.display()
            );
        }
        let mut f1 = open_regular_no_follow(path)?;
        let f1_meta = f1.metadata()?;
        if f1_meta.len() > max_bytes {
            bail!(
                "file {} ({} bytes) exceeds verification limit ({max_bytes} bytes)",
                path.display(),
                f1_meta.len()
            );
        }
        let (sha1, n1) = hash_open_file(&mut f1)?;
        drop(f1);
        if let Some(hook) = after_first_chunk_hook {
            hook();
        }
        let m2 = fs::symlink_metadata(path)
            .with_context(|| format!("failed to re-stat {}", path.display()))?;
        if m2.file_type().is_symlink() || !m2.is_file() {
            bail!(
                "pathname {} became non-regular/symlink during stable verification (R26 §3.5)",
                path.display()
            );
        }
        let mut f2 = open_regular_no_follow(path)?;
        let f2_meta = f2.metadata()?;
        if f2_meta.len() > max_bytes {
            bail!(
                "file {} ({} bytes) exceeds verification limit ({max_bytes} bytes)",
                path.display(),
                f2_meta.len()
            );
        }
        let (sha2, n2) = hash_open_file(&mut f2)?;
        // R27 §3.5 / R28 §2.5: Bind open-descriptor `f2_after` DIRECTLY to pathname `m3` AFTER
        // the final read finishes, and require available `modified()` timestamps to agree!
        let f2_after = f2.metadata()?;
        drop(f2);
        let m3 = fs::symlink_metadata(path)
            .with_context(|| format!("failed to post-read stat {}", path.display()))?;
        if m3.file_type().is_symlink() || !m3.is_file() {
            bail!(
                "pathname {} became non-regular/symlink during final stable read (R27 §3.5)",
                path.display()
            );
        }
        let f1_mt = f1_meta.modified().ok();
        let f2_mt = f2_meta.modified().ok();
        let f2_after_mt = f2_after.modified().ok();
        let m1_mt = m1.modified().ok();
        let m2_mt = m2.modified().ok();
        let m3_mt = m3.modified().ok();
        if n1 != n2
            || !sha1.eq_ignore_ascii_case(&sha2)
            || f1_meta.len() != f2_meta.len()
            || f2_after.len() != n2
            || m1.len() != m2.len()
            || m3.len() != n2
            || f2_after.len() != m3.len()
            || f1_mt != f2_mt
            || f2_after_mt != f2_mt
            || m1_mt != m2_mt
            || m3_mt != m2_mt
            || f2_after_mt != m3_mt
        {
            bail!(
                "pathname {} changed concurrently during non-Unix stable verification hash (R26/R27/R28 §2.5)",
                path.display()
            );
        }
        Ok((sha1, None, Some((m3.len(), m3_mt))))
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirEntryOwnership {
    Matches,
    Mismatch,
}

/// Verify an entry inside `dir_fd` matches `expected_dev_ino` (when provided) AND — when
/// `expected_sha256` is `Some(sha)` — opens the entry strictly with `O_NOFOLLOW | O_NONBLOCK`,
/// verifies `fstat` (`S_IFREG`, `(st_dev, st_ino)`, and `st_nlink == 1` when `require_single_link`),
/// streams SHA-256 directly from the open descriptor up to `max_bytes`, verifies descriptor
/// stability via post-read `fstat` (`size`/`mtime`/`mtime_nsec`/`ctime`/`ctime_nsec`/`nlink`),
/// executes a confirming pass against same-tick overwrites of already-read blocks (`R9-05`), AND
/// rechecks `fstatat(dir_fd, name_c)` identity!
///
/// Crucially distinguishes verification errors (e.g. exceeding `max_bytes`, I/O error -> `Err`)
/// from genuine ownership mismatch (`Ok(Mismatch)`) so oversized transaction-owned artifacts are
/// NEVER silently ignored or misclassified (`R9-01` & `R9-02`)!
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn verify_dir_entry_matches_dev_ino_and_sha_inner(
    dir_fd: libc::c_int,
    name_c: &std::ffi::CString,
    expected_dev_ino: Option<(u64, u64)>,
    expected_sha256: Option<&str>,
    max_bytes: u64,
    require_single_link: bool,
    confirm_second_pass: bool,
    mid_read_hook: Option<&dyn Fn()>,
) -> Result<DirEntryOwnership> {
    use std::io::{Seek, SeekFrom};
    use std::os::unix::io::{AsRawFd, FromRawFd};

    if let Some(exp_sha) = expected_sha256 {
        let raw_fd = unsafe {
            libc::openat(
                dir_fd,
                name_c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOENT) | Some(libc::ELOOP) | Some(libc::ENOTDIR)
            ) {
                return Ok(DirEntryOwnership::Mismatch);
            }
            return Err(err).context("failed to open entry for ownership verification");
        }
        let mut f = unsafe { File::from_raw_fd(raw_fd) };
        let mut st_before: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(f.as_raw_fd(), &mut st_before) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed to fstat entry before ownership verification");
        }
        if (st_before.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Ok(DirEntryOwnership::Mismatch);
        }
        #[allow(clippy::unnecessary_cast)]
        let actual_id = (st_before.st_dev as u64, st_before.st_ino as u64);
        if expected_dev_ino.is_some_and(|exp| exp != actual_id) {
            return Ok(DirEntryOwnership::Mismatch);
        }
        #[allow(clippy::unnecessary_cast)]
        if require_single_link && (st_before.st_nlink as u64) != 1 {
            // Hard-linked alias exists -> cannot establish exclusive ownership; preserve!
            return Ok(DirEntryOwnership::Mismatch);
        }
        #[allow(clippy::unnecessary_cast)]
        let expected_size = st_before.st_size as u64;
        if expected_size > max_bytes {
            bail!(
                "file size ({expected_size} bytes) exceeds ownership verification bound ({max_bytes} bytes)"
            );
        }

        let stream_hash = |file: &mut File, hook: Option<&dyn Fn()>| -> Result<(String, u64)> {
            let mut hasher = Sha256Hasher::new();
            let mut buf = [0u8; STREAM_BUF_BYTES];
            let mut total = 0u64;
            let mut fired_hook = false;
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                total = total.saturating_add(n as u64);
                if total > max_bytes {
                    bail!("file grew past ownership verification bound ({max_bytes} bytes)");
                }
                hasher.update(&buf[..n]);
                if !fired_hook && let Some(cb) = hook {
                    fired_hook = true;
                    cb();
                }
            }
            Ok((hasher.finalize(), total))
        };

        let stat_unchanged = |a: &libc::stat, b: &libc::stat| -> bool {
            #[allow(clippy::unnecessary_cast)]
            let ok = a.st_dev == b.st_dev
                && a.st_ino == b.st_ino
                && a.st_size == b.st_size
                && a.st_mtime == b.st_mtime
                && a.st_mtime_nsec == b.st_mtime_nsec
                && a.st_ctime == b.st_ctime
                && a.st_ctime_nsec == b.st_ctime_nsec
                && (!require_single_link || (b.st_nlink as u64) == 1);
            ok
        };

        let (sha1, total1) = stream_hash(&mut f, mid_read_hook)?;
        if total1 != expected_size || !sha1.eq_ignore_ascii_case(exp_sha) {
            return Ok(DirEntryOwnership::Mismatch);
        }
        // R9-05: Post-read `fstat` verifies descriptor stability across the entire streamed read!
        let mut st_after1: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(f.as_raw_fd(), &mut st_after1) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed to post-fstat entry during ownership verification");
        }
        if !stat_unchanged(&st_before, &st_after1) {
            return Ok(DirEntryOwnership::Mismatch);
        }

        // Defense against coarse-timestamp filesystems where an independent open-FD writer
        // overwrites an already-read block during pass 1 within the same timestamp tick (`R9-05`):
        // rewind and confirm digest + `fstat` stability on a 2nd streaming pass for ALL non-empty
        // files up to `max_bytes` (no arbitrary 64 MiB cutoff!) before irreversible removal!
        if confirm_second_pass && expected_size > 0 {
            f.seek(SeekFrom::Start(0))?;
            let (sha2, total2) = stream_hash(&mut f, None)?;
            if total2 != expected_size || !sha2.eq_ignore_ascii_case(exp_sha) {
                return Ok(DirEntryOwnership::Mismatch);
            }
            let mut st_after2: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(f.as_raw_fd(), &mut st_after2) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .context("failed to confirm-fstat entry during ownership verification");
            }
            if !stat_unchanged(&st_before, &st_after2) {
                return Ok(DirEntryOwnership::Mismatch);
            }
        }

        // Final directory-entry identity recheck right before returning `Matches` (`R9-05` & `R10-02`).
        let mut dir_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd,
                name_c.as_ptr(),
                &mut dir_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(DirEntryOwnership::Mismatch);
            }
            return Err(err).context("failed to fstatat entry during ownership verification");
        }
        #[allow(clippy::unnecessary_cast)]
        if (dir_st.st_dev as u64, dir_st.st_ino as u64) != actual_id {
            return Ok(DirEntryOwnership::Mismatch);
        }
        Ok(DirEntryOwnership::Matches)
    } else {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc =
            unsafe { libc::fstatat(dir_fd, name_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(DirEntryOwnership::Mismatch);
            }
            return Err(err).context("failed to fstatat entry during ownership verification");
        }
        #[allow(clippy::unnecessary_cast)]
        let actual_id = (st.st_dev as u64, st.st_ino as u64);
        if expected_dev_ino.is_none_or(|exp| exp == actual_id) {
            Ok(DirEntryOwnership::Matches)
        } else {
            Ok(DirEntryOwnership::Mismatch)
        }
    }
}

#[cfg(unix)]
#[derive(Default, Clone, Copy)]
struct VerifyUnlinkHooks<'a> {
    pass1_hook: Option<&'a dyn Fn()>,
    pass2_hook: Option<&'a dyn Fn()>,
    pre_unlink_hook: Option<&'a dyn Fn()>,
    post_iso_hash_hook: Option<&'a dyn Fn()>,
    /// Optional fail-closed gate invoked AFTER all expensive pre-isolation streamed hashes (and
    /// again AFTER post-isolation hashing, IMMEDIATELY before `unlinkat(iso_c)` — `R20` #1):
    /// returning `Ok(false)` restores original mode (and moves `iso_c -> name_c` back when
    /// already isolated) and returns `VerifyUnlinkOutcome::AbortedByGate` WITHOUT deleting the
    /// durable file!
    pre_commit_gate: Option<&'a dyn Fn() -> Result<bool>>,
    /// Optional post-isolation-ONLY gate invoked strictly AFTER post-isolation hashing and
    /// strictly BEFORE `unlinkat(iso_c)` (`R33` P0-04): used to persist `PreUnlink` / `Unlinking`
    /// state right before the inode is destroyed so a post-unlink crash + inode reuse can NEVER
    /// promote a reused-inode occupant into a vacant live destination!
    post_iso_pre_unlink_gate: Option<&'a dyn Fn() -> Result<bool>>,
    /// Minimum required `st_nlink` (defaults to `1`; set `Some(2)` for two-link alias removal so
    /// a concurrent drop from `2 -> 1` NEVER deletes the file's last surviving link — `R19` #7!).
    min_links: Option<u64>,
    #[cfg(test)]
    skip_open_fd_check_for_test: bool,
    #[cfg(test)]
    inject_post_iso_io_err_for_test: bool,
    #[cfg(test)]
    inject_post_iso_fstatat_eio_for_test: bool,
    #[cfg(test)]
    inject_post_unlink_io_err_for_test: bool,
    #[cfg(test)]
    inject_post_unlink_lease_result_for_test: Option<i32>,
    #[cfg(test)]
    after_unlink_before_lease_hook: Option<&'a dyn Fn()>,
    #[cfg(test)]
    after_iso_rename_hook: Option<&'a dyn Fn()>,
    #[cfg(test)]
    after_iso_verify_before_hash_hook: Option<&'a dyn Fn()>,
    #[cfg(test)]
    pre_unlink_raw_hook: Option<&'a dyn Fn()>,
}

#[cfg(any(target_os = "linux", all(test, unix)))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PostUnlinkLeaseStatus {
    Active,
    Broken,
    SyscallError,
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn classify_post_unlink_lease_result(cur_lease: i32, wrlck: i32) -> PostUnlinkLeaseStatus {
    if cur_lease < 0 {
        PostUnlinkLeaseStatus::SyscallError
    } else if cur_lease != wrlck {
        PostUnlinkLeaseStatus::Broken
    } else {
        PostUnlinkLeaseStatus::Active
    }
}

/// Typed status returned by [`unlink_regular_if_owned_held_fd`] and
/// [`unlink_regular_if_owned_held_fd_gated`] (`R20` Blockers #1, #2, #3): distinguishes confirmed
/// unlink, proven absence, unrelated replacement inode, ownership/link-count mismatch, and
/// pre-commit gate abort so callers NEVER report success on unfinished WAL cleanup!
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerifiedUnlinkStatus {
    Unlinked,
    AlreadyAbsent,
    DifferentInode,
    OwnershipMismatch,
    AbortedByGate,
}

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
enum VerifyUnlinkOutcome {
    Unlinked,
    /// Pathname returned `ENOENT` at initial `openat` (distinct from ownership mismatch — `R20` #3).
    AlreadyAbsent,
    /// Pathname holds a regular file whose `(st_dev, st_ino)` differs from `expected_dev_ino`
    /// (independent replacement — `R20` #2).
    DifferentInode,
    MismatchBeforeUnlink,
    /// `hooks.pre_commit_gate` returned `Ok(false)` after streamed verification; file was
    /// preserved intact on disk with original permissions restored (`R20` #1).
    AbortedByGate,
    /// Another process or handle currently holds an advisory lock (`flock`) or open file
    /// descriptor (`F_SETLEASE` / `libproc` / `/proc`) on this inode. Callers MUST treat this
    /// as a retryable error (never `PreimageDrifted`, never `ROLLED_BACK`) and NEVER call
    /// `unlinkat` (`R10-02` & Round-11 Blocker #2/#3).
    BusyRetryable(&'static str),
    /// Defense-in-depth fallback: an unobservable concurrent open-FD edit raced after final
    /// verification and was detected via the live held descriptor BEFORE closing it, with full
    /// modified contents verified-published non-replacing to `rescued_name` (`R10-02` / `R33` P1-03).
    RescuedConcurrentEdit {
        rescued_name: String,
        lease_broken: bool,
    },
}

#[cfg(target_os = "macos")]
fn macos_libproc_check_no_other_open_fd(
    st: &libc::stat,
    self_fd: libc::c_int,
) -> std::result::Result<(), &'static str> {
    const PROC_UID_ONLY: u32 = 4;
    const PROC_PIDFDVNODEINFO: libc::c_int = 1;

    #[repr(C)]
    struct ProcFileInfo {
        fi_openflags: u32,
        fi_status: u32,
        fi_offset: libc::off_t,
        fi_type: i32,
        fi_guardflags: u32,
    }

    #[repr(C)]
    struct VnodeFdInfo {
        pfi: ProcFileInfo,
        pvi: libc::vnode_info,
    }

    let euid = unsafe { libc::geteuid() };
    if st.st_uid != euid || (st.st_mode & 0o022) != 0 {
        return Err(
            "file is writable by another UID or not owned by euid; libproc UID scan cannot exclude other writers",
        );
    }
    let target_dev = st.st_dev as u32;
    let target_ino = st.st_ino;

    let check_pid = |pid: libc::c_int,
                     skip_fd: Option<libc::c_int>|
     -> std::result::Result<(), &'static str> {
        let fd_sz = std::mem::size_of::<libc::proc_fdinfo>();
        let mut fds: Vec<libc::proc_fdinfo> = Vec::new();
        let mut n = 0usize;
        let mut enumerated = false;
        for attempt in 0..4usize {
            unsafe {
                *libc::__error() = 0;
            }
            let needed = unsafe {
                libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0)
            };
            if needed <= 0 {
                let err = std::io::Error::last_os_error().raw_os_error();
                if err == Some(libc::ESRCH) || (needed == 0 && err == Some(0)) {
                    return Ok(());
                }
                return Err("inconclusive libproc FD size query");
            }
            let min_cap = (needed as usize / fd_sz).saturating_add(32 << attempt);
            if fds.len() < min_cap {
                fds.resize(min_cap, unsafe { std::mem::zeroed() });
            }
            let buf_bytes = fds.len() * fd_sz;
            unsafe {
                *libc::__error() = 0;
            }
            let filled = unsafe {
                libc::proc_pidinfo(
                    pid,
                    libc::PROC_PIDLISTFDS,
                    0,
                    fds.as_mut_ptr() as *mut libc::c_void,
                    buf_bytes as libc::c_int,
                )
            };
            if filled <= 0 {
                let err = std::io::Error::last_os_error().raw_os_error();
                if err == Some(libc::ESRCH) || (filled == 0 && err == Some(0)) {
                    return Ok(());
                }
                return Err("inconclusive libproc FD enumeration");
            }
            if (filled as usize) < buf_bytes {
                n = filled as usize / fd_sz;
                enumerated = true;
                break;
            }
        }
        if !enumerated {
            return Err("inconclusive libproc FD enumeration (buffer truncated)");
        }
        let vfi_sz = std::mem::size_of::<VnodeFdInfo>() as libc::c_int;
        for info in &fds[..n] {
            if info.proc_fdtype as libc::c_int != libc::PROX_FDTYPE_VNODE {
                continue;
            }
            if skip_fd == Some(info.proc_fd) {
                continue;
            }
            let mut vfi: VnodeFdInfo = unsafe { std::mem::zeroed() };
            unsafe {
                *libc::__error() = 0;
            }
            let got = unsafe {
                libc::proc_pidfdinfo(
                    pid,
                    info.proc_fd,
                    PROC_PIDFDVNODEINFO,
                    &mut vfi as *mut VnodeFdInfo as *mut libc::c_void,
                    vfi_sz,
                )
            };
            if got == vfi_sz {
                // `O_EVTONLY` descriptors (e.g. Spotlight/kqueue metadata watchers) cannot read
                // or write file contents; every real open descriptor (`O_RDONLY`/`O_WRONLY`/`O_RDWR`)
                // is detected and treated as busy.
                if (vfi.pfi.fi_openflags as libc::c_int & libc::O_EVTONLY) != 0 {
                    continue;
                }
                if vfi.pvi.vi_stat.vst_dev == target_dev && vfi.pvi.vi_stat.vst_ino == target_ino {
                    return Err("file has active open file descriptor(s) (libproc vnode scan)");
                }
            } else if got <= 0 {
                let err = std::io::Error::last_os_error().raw_os_error();
                // `EBADF`/`ENOENT`/`ESRCH`: descriptor closed or process exited concurrently.
                if matches!(
                    err,
                    Some(libc::EBADF) | Some(libc::ENOENT) | Some(libc::ESRCH)
                ) {
                    continue;
                }
                // `EPERM`: XNU per-vnode MAC restriction (`mac_vnode_check_stat`) on TCC-protected
                // private Apple OS daemon containers. ONLY tolerate `EPERM` when `proc_pidpath`
                // proves the peer is a SIP-protected Apple system binary under `/System/` or
                // `/usr/libexec/`; fail closed on `EPERM` for ANY user/third-party process!
                if err == Some(libc::EPERM) {
                    let mut path_buf = [0u8; 4096];
                    let plen = unsafe {
                        libc::proc_pidpath(
                            pid,
                            path_buf.as_mut_ptr() as *mut libc::c_void,
                            path_buf.len() as u32,
                        )
                    };
                    if plen > 0 {
                        let p = &path_buf[..(plen as usize).min(path_buf.len())];
                        if p.starts_with(b"/System/") || p.starts_with(b"/usr/libexec/") {
                            continue;
                        }
                    }
                    return Err(
                        "inconclusive libproc vnode inspection (EPERM on non-system process)",
                    );
                }
                return Err("inconclusive libproc vnode inspection");
            } else {
                return Err("inconclusive libproc vnode inspection (short struct)");
            }
        }
        Ok(())
    };

    let my_pid = unsafe { libc::getpid() };
    check_pid(my_pid, Some(self_fd))?;

    let pid_sz = std::mem::size_of::<libc::c_int>();
    let mut pids: Vec<libc::c_int> = Vec::new();
    let mut n_pids = 0usize;
    let mut listed = false;
    for attempt in 0..4usize {
        unsafe {
            *libc::__error() = 0;
        }
        let pid_bytes =
            unsafe { libc::proc_listpids(PROC_UID_ONLY, euid, std::ptr::null_mut(), 0) };
        if pid_bytes <= 0 {
            return Err("inconclusive libproc PID size query");
        }
        let min_cap = (pid_bytes as usize / pid_sz).saturating_add(64 << attempt);
        if pids.len() < min_cap {
            pids.resize(min_cap, 0);
        }
        let buf_bytes = pids.len() * pid_sz;
        unsafe {
            *libc::__error() = 0;
        }
        let got_bytes = unsafe {
            libc::proc_listpids(
                PROC_UID_ONLY,
                euid,
                pids.as_mut_ptr() as *mut libc::c_void,
                buf_bytes as libc::c_int,
            )
        };
        if got_bytes <= 0 {
            return Err("inconclusive libproc PID enumeration");
        }
        if (got_bytes as usize) < buf_bytes {
            n_pids = got_bytes as usize / pid_sz;
            listed = true;
            break;
        }
    }
    if !listed {
        return Err("inconclusive libproc PID enumeration (buffer truncated)");
    }
    for &pid in &pids[..n_pids] {
        if pid <= 0 || pid == my_pid {
            continue;
        }
        check_pid(pid, None)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
extern "C" fn linux_lease_sigio_handler(_sig: libc::c_int) {}

/// Ensure `SIGIO` will not terminate this process when Linux sends a lease-break notification for
/// `F_SETLEASE(F_WRLCK)` (default Linux `SIGIO` disposition is Term). Installs a no-op
/// `SA_RESTART` handler only if the current disposition is `SIG_DFL`.
#[cfg(target_os = "linux")]
fn ensure_linux_sigio_safe() -> bool {
    static SIGIO_READY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SIGIO_READY.get_or_init(|| unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(libc::SIGIO, std::ptr::null(), &mut old) != 0 {
            return false;
        }
        if old.sa_sigaction != libc::SIG_DFL {
            return true;
        }
        let mut act: libc::sigaction = std::mem::zeroed();
        act.sa_sigaction = linux_lease_sigio_handler as *const () as libc::sighandler_t;
        act.sa_flags = libc::SA_RESTART;
        if libc::sigemptyset(&mut act.sa_mask) != 0 {
            return false;
        }
        libc::sigaction(libc::SIGIO, &act, std::ptr::null_mut()) == 0
    })
}

#[cfg(target_os = "linux")]
fn linux_procfs_check_no_other_open_fd(
    st: &libc::stat,
    self_fd: libc::c_int,
) -> std::result::Result<(), &'static str> {
    use std::os::unix::fs::MetadataExt;

    let euid = unsafe { libc::geteuid() };
    #[allow(clippy::unnecessary_cast)]
    let (target_dev, target_ino) = (st.st_dev as u64, st.st_ino as u64);
    if st.st_uid != euid || (st.st_mode & 0o022) != 0 {
        return Err(
            "file is writable by another UID or not owned by euid; /proc fallback cannot exclude other writers",
        );
    }

    let check_proc_fd_dir = |fd_dir: &Path,
                             skip_fd: Option<libc::c_int>,
                             allow_missing_dir: bool,
                             allow_foreign_uid_eacces: bool|
     -> std::result::Result<(), &'static str> {
        let rd = match fs::read_dir(fd_dir) {
            Ok(rd) => rd,
            Err(e)
                if allow_missing_dir
                    && (e.kind() == std::io::ErrorKind::NotFound
                        || e.raw_os_error() == Some(libc::ESRCH)) =>
            {
                return Ok(());
            }
            Err(e)
                if allow_foreign_uid_eacces
                    && (e.kind() == std::io::ErrorKind::PermissionDenied
                        || matches!(e.raw_os_error(), Some(libc::EACCES) | Some(libc::EPERM))) =>
            {
                return Ok(());
            }
            Err(_) => return Err("inconclusive /proc fd directory scan"),
        };
        for entry_res in rd {
            let entry = match entry_res {
                Ok(e) => e,
                Err(e)
                    if allow_missing_dir
                        && (e.kind() == std::io::ErrorKind::NotFound
                            || e.raw_os_error() == Some(libc::ESRCH)) =>
                {
                    return Ok(());
                }
                Err(_) => return Err("inconclusive /proc fd entry scan"),
            };
            let Some(name_str) = entry.file_name().to_str().map(|s| s.to_string()) else {
                continue;
            };
            let Ok(fd_num) = name_str.parse::<libc::c_int>() else {
                continue;
            };
            if skip_fd == Some(fd_num) {
                continue;
            }
            match fs::metadata(entry.path()) {
                Ok(meta) => {
                    if meta.is_file() && meta.dev() == target_dev && meta.ino() == target_ino {
                        return Err("file has active open file descriptor(s) (/proc fd scan)");
                    }
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::NotFound
                        || e.raw_os_error() == Some(libc::ESRCH) => {}
                Err(e)
                    if allow_foreign_uid_eacces
                        && (e.kind() == std::io::ErrorKind::PermissionDenied
                            || matches!(
                                e.raw_os_error(),
                                Some(libc::EACCES) | Some(libc::EPERM)
                            )) => {}
                Err(_) => return Err("inconclusive /proc fd metadata inspection"),
            }
        }
        Ok(())
    };

    check_proc_fd_dir(Path::new("/proc/self/fd"), Some(self_fd), false, false)?;
    let my_pid = std::process::id();
    let proc_rd = fs::read_dir("/proc").map_err(|_| "inconclusive /proc process scan")?;
    for entry_res in proc_rd {
        let entry = entry_res.map_err(|_| "inconclusive /proc directory read")?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == my_pid {
            continue;
        }
        let pid_meta = match entry.metadata() {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err("inconclusive /proc process metadata scan"),
        };
        // Attempt `/proc/<pid>/fd` inspection across ALL PIDs so privileged callers
        // (root / `CAP_DAC_READ_SEARCH`) scan every UID; unprivileged callers only tolerate
        // `EACCES`/`EPERM` on foreign-UID processes (same-UID errors always fail closed, and
        // `st.st_uid == euid && (st.st_mode & 0o022) == 0` + `fchmod(0o400)` exclude non-root
        // foreign UIDs).
        check_proc_fd_dir(&entry.path().join("fd"), None, true, pid_meta.uid() != euid)?;
    }
    Ok(())
}

/// RAII wrapper for an open descriptor holding an exclusive advisory `flock`, an optional Linux
/// kernel write lease (`F_SETLEASE(F_WRLCK)`), and an optional pre-unlink `fchmod(0o400)`
/// read-only write barrier. `Drop` unconditionally restores `orig_mode` (if armed), releases
/// `F_SETLEASE(F_UNLCK)`, and explicitly unlocks `flock(LOCK_UN)` BEFORE closing the file
/// descriptor (preventing stale `flock` retention across concurrent `fork()`-before-`exec()`)!
#[cfg(unix)]
struct HeldExclusiveFile {
    file: File,
    flock_active: bool,
    #[cfg(target_os = "linux")]
    lease_active: bool,
    restore_mode: Option<libc::mode_t>,
}

#[cfg(unix)]
impl HeldExclusiveFile {
    fn has_kernel_lease(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.lease_active
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    fn freeze_read_only(
        &mut self,
        orig_mode: libc::mode_t,
    ) -> std::result::Result<(), &'static str> {
        use std::os::unix::io::AsRawFd;
        if unsafe { libc::fchmod(self.file.as_raw_fd(), 0o400) } != 0 {
            return Err("failed to apply pre-unlink read-only write barrier (fchmod)");
        }
        self.restore_mode = Some(orig_mode);
        Ok(())
    }

    fn disarm_mode_restore(&mut self) {
        self.restore_mode = None;
    }

    fn restore_mode_strict(&mut self) -> Result<()> {
        use std::os::unix::io::AsRawFd;
        if let Some(orig_mode) = self.restore_mode.take()
            && unsafe { libc::fchmod(self.file.as_raw_fd(), orig_mode) } != 0
        {
            self.restore_mode = Some(orig_mode);
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed to restore original mode {:04o} after read-only barrier via fchmod",
                    orig_mode & 0o7777
                )
            });
        }
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for HeldExclusiveFile {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        if let Some(orig_mode) = self.restore_mode.take() {
            unsafe {
                let _ = libc::fchmod(self.file.as_raw_fd(), orig_mode);
            }
        }
        #[cfg(target_os = "linux")]
        if self.lease_active {
            self.lease_active = false;
            unsafe {
                let _ = libc::fcntl(self.file.as_raw_fd(), libc::F_SETLEASE, libc::F_UNLCK);
            }
        }
        if self.flock_active {
            self.flock_active = false;
            unsafe {
                let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

#[cfg(unix)]
const TRANSIENT_FORK_FD_RETRY_ATTEMPTS: usize = 4;
#[cfg(unix)]
const TRANSIENT_FORK_FD_RETRY_DELAY_MS: u64 = 15;

/// Acquire non-blocking advisory `flock(LOCK_EX | LOCK_NB)` AND verify zero other open file
/// descriptors hold `st`'s inode (`F_SETLEASE(F_WRLCK)` with `SIGIO` handled + fail-closed `/proc`
/// fallback on Linux; fail-closed XNU `libproc` `(dev, ino)` vnode scan on macOS) BEFORE any
/// destructive unlink (`R10-02` & R12 Blocker #2). Unexpected `flock` errors or inconclusive
/// descriptor scans fail closed!
#[cfg(unix)]
fn acquire_exclusive_fd_guard(
    file: File,
    st: &libc::stat,
    skip_open_fd_check: bool,
) -> std::result::Result<HeldExclusiveFile, &'static str> {
    use std::os::unix::io::AsRawFd;

    let mut flock_active = false;
    for attempt in 0..TRANSIENT_FORK_FD_RETRY_ATTEMPTS {
        let flock_rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if flock_rc == 0 {
            flock_active = true;
            break;
        }
        let err = std::io::Error::last_os_error();
        #[allow(unreachable_patterns)]
        match err.raw_os_error() {
            Some(libc::EWOULDBLOCK) | Some(libc::EAGAIN) => {
                if attempt + 1 < TRANSIENT_FORK_FD_RETRY_ATTEMPTS {
                    std::thread::sleep(std::time::Duration::from_millis(
                        TRANSIENT_FORK_FD_RETRY_DELAY_MS,
                    ));
                    continue;
                }
                return Err("file is actively locked (flock) by another process");
            }
            Some(libc::ENOSYS) | Some(libc::ENOTSUP) | Some(libc::EOPNOTSUPP) => {
                break;
            }
            _ => {
                return Err("advisory flock check failed; refusing destructive operation");
            }
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut held = HeldExclusiveFile {
        file,
        flock_active,
        #[cfg(target_os = "linux")]
        lease_active: false,
        restore_mode: None,
    };

    if skip_open_fd_check {
        return Ok(held);
    }

    #[cfg(target_os = "linux")]
    {
        if !ensure_linux_sigio_safe() {
            return Err("failed to install safe SIGIO handler before F_SETLEASE");
        }
        for attempt in 0..TRANSIENT_FORK_FD_RETRY_ATTEMPTS {
            let lease_rc =
                unsafe { libc::fcntl(held.file.as_raw_fd(), libc::F_SETLEASE, libc::F_WRLCK) };
            if lease_rc == 0 {
                held.lease_active = true;
                return Ok(held);
            }
            let err = std::io::Error::last_os_error();
            #[allow(unreachable_patterns)]
            match err.raw_os_error() {
                Some(libc::EAGAIN) | Some(libc::EWOULDBLOCK) => {
                    if attempt + 1 < TRANSIENT_FORK_FD_RETRY_ATTEMPTS {
                        std::thread::sleep(std::time::Duration::from_millis(
                            TRANSIENT_FORK_FD_RETRY_DELAY_MS,
                        ));
                        continue;
                    }
                    return Err("file has active open file descriptor(s) (F_SETLEASE EAGAIN)");
                }
                Some(libc::EACCES)
                | Some(libc::EPERM)
                | Some(libc::EINVAL)
                | Some(libc::EOPNOTSUPP)
                | Some(libc::ENOSYS)
                | Some(libc::ENOTSUP) => {
                    let mut last_err = "";
                    for scan_attempt in 0..TRANSIENT_FORK_FD_RETRY_ATTEMPTS {
                        match linux_procfs_check_no_other_open_fd(st, held.file.as_raw_fd()) {
                            Ok(()) => return Ok(held),
                            Err(reason) => {
                                last_err = reason;
                                if reason.contains("active open file descriptor")
                                    && scan_attempt + 1 < TRANSIENT_FORK_FD_RETRY_ATTEMPTS
                                {
                                    std::thread::sleep(std::time::Duration::from_millis(
                                        TRANSIENT_FORK_FD_RETRY_DELAY_MS,
                                    ));
                                    continue;
                                }
                                return Err(reason);
                            }
                        }
                    }
                    return Err(last_err);
                }
                _ => return Err("F_SETLEASE failed unexpectedly; refusing destructive operation"),
            }
        }
        Err("file has active open file descriptor(s) (F_SETLEASE EAGAIN)")
    }

    #[cfg(target_os = "macos")]
    {
        let mut last_err = "";
        for attempt in 0..TRANSIENT_FORK_FD_RETRY_ATTEMPTS {
            match macos_libproc_check_no_other_open_fd(st, held.file.as_raw_fd()) {
                Ok(()) => return Ok(held),
                Err(reason) => {
                    last_err = reason;
                    if reason.contains("active open file descriptor")
                        && attempt + 1 < TRANSIENT_FORK_FD_RETRY_ATTEMPTS
                    {
                        std::thread::sleep(std::time::Duration::from_millis(
                            TRANSIENT_FORK_FD_RETRY_DELAY_MS,
                        ));
                        continue;
                    }
                    return Err(reason);
                }
            }
        }
        Err(last_err)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (held, st);
        Err("open-FD exclusion scan is unsupported on this Unix platform")
    }
}

#[cfg(unix)]
fn recheck_exclusive_fd_before_unlink(
    held: &HeldExclusiveFile,
    st: &libc::stat,
    skip_open_fd_check: bool,
) -> Option<&'static str> {
    if skip_open_fd_check {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        if held.lease_active {
            let cur = unsafe { libc::fcntl(held.file.as_raw_fd(), libc::F_GETLEASE) };
            if cur != libc::F_WRLCK {
                return Some("exclusive kernel file lease was broken by a concurrent opener");
            }
            return None;
        }
        let mut last_err = "";
        for attempt in 0..TRANSIENT_FORK_FD_RETRY_ATTEMPTS {
            match linux_procfs_check_no_other_open_fd(st, held.file.as_raw_fd()) {
                Ok(()) => return None,
                Err(reason) => {
                    last_err = reason;
                    if reason.contains("active open file descriptor")
                        && attempt + 1 < TRANSIENT_FORK_FD_RETRY_ATTEMPTS
                    {
                        std::thread::sleep(std::time::Duration::from_millis(
                            TRANSIENT_FORK_FD_RETRY_DELAY_MS,
                        ));
                        continue;
                    }
                    return Some(reason);
                }
            }
        }
        Some(last_err)
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        let mut last_err = "";
        for attempt in 0..TRANSIENT_FORK_FD_RETRY_ATTEMPTS {
            match macos_libproc_check_no_other_open_fd(st, held.file.as_raw_fd()) {
                Ok(()) => return None,
                Err(reason) => {
                    last_err = reason;
                    if reason.contains("active open file descriptor")
                        && attempt + 1 < TRANSIENT_FORK_FD_RETRY_ATTEMPTS
                    {
                        std::thread::sleep(std::time::Duration::from_millis(
                            TRANSIENT_FORK_FD_RETRY_DELAY_MS,
                        ));
                        continue;
                    }
                    return Some(reason);
                }
            }
        }
        Some(last_err)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (held, st);
        Some("open-FD exclusion scan is unsupported on this Unix platform")
    }
}

/// Pre-check whether an existing regular file at `name_c` is idle (no advisory `flock` and no
/// other open file descriptor) BEFORE detaching or exchanging it (`R10-02` & R12 Blocker #2).
#[cfg(unix)]
fn check_dir_entry_idle_no_lock_or_open_fd(
    dir_fd: libc::c_int,
    name_c: &std::ffi::CString,
    skip_open_fd_check: bool,
) -> Result<Option<&'static str>> {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let raw_fd = unsafe {
        libc::openat(
            dir_fd,
            name_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::ENOENT) | Some(libc::ELOOP) | Some(libc::ENOTDIR)
        ) {
            return Ok(None);
        }
        return Err(err).context("failed to open target for idle lock/open-FD check");
    }
    let f = unsafe { File::from_raw_fd(raw_fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(f.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to fstat target during idle lock/open-FD check");
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Ok(None);
    }
    match acquire_exclusive_fd_guard(f, &st, skip_open_fd_check) {
        Ok(_held) => Ok(None),
        Err(reason) => Ok(Some(reason)),
    }
}

/// Return `true` iff `held.file` currently has `st_nlink == 0` (meaning dropping `held` would
/// destroy the last surviving copy of the inode's bytes on disk — `R33` P0-05).
#[cfg(unix)]
fn is_held_zero_link(held: &HeldExclusiveFile) -> bool {
    use std::os::unix::io::AsRawFd;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(held.file.as_raw_fd(), &mut st) };
    rc == 0 && st.st_nlink == 0
}

/// Verify AFTER a pathname-based non-replacing publication that `pub_c` inside `dir_fd` ACTUALLY
/// holds the pinned regular inode `exp_id` AND that the still-open descriptor `held_fd` retains
/// `st_nlink >= 1` (`R33` P0-05).
#[cfg(unix)]
fn verify_published_entry_matches_id(
    dir_fd: libc::c_int,
    pub_c: &std::ffi::CString,
    exp_id: (u64, u64),
    held_fd: libc::c_int,
) -> std::io::Result<bool> {
    let mut pub_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            dir_fd,
            pub_c.as_ptr(),
            &mut pub_st,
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
    let mut fd_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(held_fd, &mut fd_st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    #[allow(clippy::unnecessary_cast)]
    Ok((pub_st.st_mode & libc::S_IFMT) == libc::S_IFREG
        && (pub_st.st_dev as u64, pub_st.st_ino as u64) == exp_id
        && (fd_st.st_nlink as u64) >= 1)
}

/// Unified live-FD rescue helper (`R32` P0-05 & P1-03, `R33` P0-05 & P1-03):
/// 1. Unless `already_verified_changed`, independently re-hashes `held.file` — if bytes STILL match
///    `(expected_size, expected_sha256)`, NEVER republishes an unchanged failed publication under a
///    new inode! Returns `MismatchBeforeUnlink` (or bails with compound lease+sync diagnostics if
///    `post_lease_broken`).
/// 2. If bytes ACTUALLY changed: streams `held.file` into an `O_CREAT|O_EXCL|O_NOFOLLOW` temp file,
///    pins `rescue_tmp_id` via `fstat`, applies exact `orig_mode`, fsyncs it, and keeps BOTH `rf`
///    and `held` open across BOTH pre-publication check AND post-publication `fstatat(pub_c) ==
///    rescue_tmp_id` verification (retrying once with a fresh temp name if replaced before rename!).
/// 3. Retains BOTH exact `rescued_name` AND `post_lease_broken` across successful rescues and
///    compound errors (`R33` P1-03)!
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn rescue_held_fd_if_changed_in_dir_fd(
    dir_fd: libc::c_int,
    held: &mut HeldExclusiveFile,
    orig_mode: libc::mode_t,
    expected_size: u64,
    expected_sha256: &str,
    restore_c: Option<&std::ffi::CString>,
    pfx: &str,
    name_str: &str,
    iso_name: &str,
    post_lease_broken: bool,
    already_verified_changed: bool,
) -> Result<VerifyUnlinkOutcome> {
    use std::ffi::CString;
    use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
    use std::os::unix::io::{AsRawFd, FromRawFd};

    let lease_note = if post_lease_broken {
        "; AND exclusive kernel write lease was broken"
    } else {
        ""
    };

    if !already_verified_changed {
        let verify_res: Result<(String, u64)> = (|| {
            held.file.seek(SeekFrom::Start(0))?;
            let mut hasher = Sha256Hasher::new();
            let mut total: u64 = 0;
            let mut buf = [0u8; STREAM_BUF_BYTES];
            loop {
                let n = held.file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                total = total.saturating_add(n as u64);
            }
            Ok((hasher.finalize(), total))
        })();
        match verify_res {
            Err(io_err) => {
                held.disarm_mode_restore();
                let sync_note = match fsync_dir_fd_strict(dir_fd) {
                    Ok(()) => String::new(),
                    Err(se) => format!("; AND directory fsync failed ({se})"),
                };
                return Err(io_err).context(format!(
                    "failed verifying zero-link held FD bytes for {name_str} ({iso_name}) before rescue (R32 P0-05){lease_note}{sync_note}"
                ));
            }
            Ok((sha_now, total_now))
                if total_now == expected_size && sha_now.eq_ignore_ascii_case(expected_sha256) =>
            {
                // Unchanged zero-link original: NEVER republish an unchanged copy of a failed
                // publication under a brand-new inode (`R32` P0-05)! Only sync `dir_fd` when we
                // already mutated the directory or observed a broken lease!
                held.disarm_mode_restore();
                if post_lease_broken {
                    let sync_note = match fsync_dir_fd_strict(dir_fd) {
                        Ok(()) => String::new(),
                        Err(se) => format!("; AND directory fsync failed ({se})"),
                    };
                    bail!(
                        "exclusive kernel write lease on {name_str} was broken before unlink completed (bytes unchanged; refusing unverified lease retirement; R24 §5.3 / R32 P1-03){sync_note}"
                    );
                }
                return Ok(VerifyUnlinkOutcome::MismatchBeforeUnlink);
            }
            Ok(_) => {}
        }
    }

    let tmp_still_pinned = |tmp_c: &CString, exp_id: (u64, u64)| -> std::io::Result<bool> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(dir_fd, tmp_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0
        {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOENT) {
                return Ok(false);
            }
            return Err(e);
        }
        #[allow(clippy::unnecessary_cast)]
        Ok((st.st_mode & libc::S_IFMT) == libc::S_IFREG
            && (st.st_dev as u64, st.st_ino as u64) == exp_id)
    };

    for attempt in 0..2u8 {
        let rescue_tmp_name = format!(".{pfx}.recovered-edit-tmp-{}", Uuid::new_v4());
        let rescue_tmp_c = CString::new(rescue_tmp_name.as_bytes())?;
        let rescue_raw = unsafe {
            libc::openat(
                dir_fd,
                rescue_tmp_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                (orig_mode & 0o777) as libc::c_uint,
            )
        };
        if rescue_raw < 0 {
            let err = std::io::Error::last_os_error();
            held.disarm_mode_restore();
            let sync_note = match fsync_dir_fd_strict(dir_fd) {
                Ok(()) => String::new(),
                Err(se) => format!("; AND directory fsync failed ({se})"),
            };
            return Err(err).context(format!(
                "concurrent edit detected on {name_str} AND rescue temp file creation failed (R32 P0-05 / P1-03){lease_note}{sync_note}"
            ));
        }
        let mut rf = unsafe { File::from_raw_fd(rescue_raw) };
        let mut rf_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(rf.as_raw_fd(), &mut rf_st) } != 0 {
            let err = std::io::Error::last_os_error();
            drop(rf);
            held.disarm_mode_restore();
            let sync_note = match fsync_dir_fd_strict(dir_fd) {
                Ok(()) => String::new(),
                Err(se) => format!("; AND directory fsync failed ({se})"),
            };
            return Err(err).context(format!(
                "concurrent edit detected on {name_str} AND fstat of rescue temp {rescue_tmp_name} failed (R32 P0-05){lease_note}{sync_note}"
            ));
        }
        #[allow(clippy::unnecessary_cast)]
        let rescue_tmp_id = (rf_st.st_dev as u64, rf_st.st_ino as u64);

        let stream_res: Result<()> = (|| {
            held.file.seek(SeekFrom::Start(0))?;
            let mut buf = [0u8; STREAM_BUF_BYTES];
            loop {
                let n = held.file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                rf.write_all(&buf[..n])?;
            }
            #[allow(clippy::unnecessary_cast)]
            fchmod_exact_unix(&rf, orig_mode as u32)?;
            rf.sync_all()?;
            Ok(())
        })();
        if let Err(se) = stream_res {
            drop(rf);
            held.disarm_mode_restore();
            let sync_note = match fsync_dir_fd_strict(dir_fd) {
                Ok(()) => String::new(),
                Err(de) => format!("; AND directory fsync failed ({de})"),
            };
            return Err(se).context(format!(
                "concurrent edit detected on {name_str} AND rescue copy/sync failed (partial temp {rescue_tmp_name}; R32 P0-05 / P1-03){lease_note}{sync_note}"
            ));
        }

        #[cfg(test)]
        TEST_RESCUE_TMP_REPLACE_HOOK.with(|cell| {
            if let Some(cb) = cell.borrow_mut().as_mut() {
                cb(Path::new(&rescue_tmp_name));
            }
        });

        // Keep BOTH `rf` AND `held` open while confirming `rescue_tmp_c` STILL points to our
        // pinned `rescue_tmp_id` before publishing! If independently replaced mid-stream, refuse
        // to publish the replacement and retry once with a fresh temp name (`R32` P0-05)!
        match tmp_still_pinned(&rescue_tmp_c, rescue_tmp_id) {
            Ok(true) => {}
            Ok(false) => {
                drop(rf);
                if attempt == 0 {
                    continue;
                }
                held.disarm_mode_restore();
                let sync_note = match fsync_dir_fd_strict(dir_fd) {
                    Ok(()) => String::new(),
                    Err(se) => format!("; AND directory fsync failed ({se})"),
                };
                bail!(
                    "rescue temp sibling {rescue_tmp_name} for {name_str} was independently replaced before publication on retry; refusing to publish unrelated occupant (R32 P0-05){lease_note}{sync_note}"
                );
            }
            Err(st_err) => {
                drop(rf);
                held.disarm_mode_restore();
                let sync_note = match fsync_dir_fd_strict(dir_fd) {
                    Ok(()) => String::new(),
                    Err(se) => format!("; AND directory fsync failed ({se})"),
                };
                return Err(st_err).context(format!(
                    "failed re-stating rescue temp {rescue_tmp_name} for {name_str} before publication (R32 P0-05){lease_note}{sync_note}"
                ));
            }
        }

        #[cfg(test)]
        TEST_RESCUE_AFTER_PRECHECK_BEFORE_RENAME_HOOK.with(|cell| {
            if let Some(cb) = cell.borrow_mut().as_mut() {
                cb(Path::new(&rescue_tmp_name));
            }
        });

        let published_name: String;
        if let Some(dest_c) = restore_c {
            match atomic_rename_noreplace_in_dir_fd(dir_fd, &rescue_tmp_c, dest_c) {
                Ok(()) => {
                    // R33 P0-05(A): Post-publication identity verification WHILE `rf` and `held`
                    // remain open! If a late replacement swapped `rescue_tmp_c` right before
                    // `rename_noreplace`, `dest_c` did NOT receive `rescue_tmp_id` -> retry once
                    // with a fresh temp name so our edited bytes are NEVER lost!
                    match verify_published_entry_matches_id(
                        dir_fd,
                        dest_c,
                        rescue_tmp_id,
                        rf.as_raw_fd(),
                    ) {
                        Ok(true) => {
                            published_name = dest_c.to_string_lossy().into_owned();
                        }
                        Ok(false) => {
                            drop(rf);
                            if attempt == 0 {
                                continue;
                            }
                            held.disarm_mode_restore();
                            let sync_note = match fsync_dir_fd_strict(dir_fd) {
                                Ok(()) => String::new(),
                                Err(se) => format!("; AND directory fsync failed ({se})"),
                            };
                            bail!(
                                "post-publication verification failed for rescued {name_str}: destination did not receive pinned rescue inode {rescue_tmp_id:?} on retry (R33 P0-05){lease_note}{sync_note}"
                            );
                        }
                        Err(st_err) => {
                            drop(rf);
                            held.disarm_mode_restore();
                            let sync_note = match fsync_dir_fd_strict(dir_fd) {
                                Ok(()) => String::new(),
                                Err(se) => format!("; AND directory fsync failed ({se})"),
                            };
                            return Err(st_err).context(format!(
                                "failed post-publication identity verification for rescued {name_str} (R33 P0-05){lease_note}{sync_note}"
                            ));
                        }
                    }
                }
                Err(restore_err) => {
                    if !tmp_still_pinned(&rescue_tmp_c, rescue_tmp_id).unwrap_or(false) {
                        drop(rf);
                        if attempt == 0 {
                            continue;
                        }
                        held.disarm_mode_restore();
                        let sync_note = match fsync_dir_fd_strict(dir_fd) {
                            Ok(()) => String::new(),
                            Err(se) => format!("; AND directory fsync failed ({se})"),
                        };
                        bail!(
                            "rescue temp {rescue_tmp_name} for {name_str} was replaced after target restore failure ({restore_err}); refusing unverified conflict publication (R32 P0-05 / R33 P0-05){lease_note}{sync_note}"
                        );
                    }
                    let rescue_name = format!(".{pfx}.recovered-edit-{}", Uuid::new_v4());
                    let rescue_c = CString::new(rescue_name.as_bytes())?;
                    let pub_res =
                        atomic_rename_noreplace_in_dir_fd(dir_fd, &rescue_tmp_c, &rescue_c);
                    match pub_res {
                        Ok(()) => {
                            match verify_published_entry_matches_id(
                                dir_fd,
                                &rescue_c,
                                rescue_tmp_id,
                                rf.as_raw_fd(),
                            ) {
                                Ok(true) => {
                                    drop(rf);
                                    held.disarm_mode_restore();
                                    let sync_note = match fsync_dir_fd_strict(dir_fd) {
                                        Ok(()) => String::new(),
                                        Err(se) => format!("; AND directory fsync failed ({se})"),
                                    };
                                    bail!(
                                        "concurrent edit rescued to {rescue_name} because target could not be restored non-replacing ({restore_err}) (R32 P0-05 / R33 P0-05 / P1-03){lease_note}{sync_note}"
                                    );
                                }
                                Ok(false) => {
                                    drop(rf);
                                    if attempt == 0 {
                                        continue;
                                    }
                                    held.disarm_mode_restore();
                                    let sync_note = match fsync_dir_fd_strict(dir_fd) {
                                        Ok(()) => String::new(),
                                        Err(se) => format!("; AND directory fsync failed ({se})"),
                                    };
                                    bail!(
                                        "post-publication verification failed for conflict rescue {rescue_name} of {name_str} after target restore failure ({restore_err}): published path did not receive pinned inode {rescue_tmp_id:?} (R33 P0-05){lease_note}{sync_note}"
                                    );
                                }
                                Err(st_err) => {
                                    drop(rf);
                                    held.disarm_mode_restore();
                                    let sync_note = match fsync_dir_fd_strict(dir_fd) {
                                        Ok(()) => String::new(),
                                        Err(se) => format!("; AND directory fsync failed ({se})"),
                                    };
                                    return Err(st_err).context(format!(
                                        "failed post-publication verification for conflict rescue {rescue_name} of {name_str} (target restore failed: {restore_err}; R33 P0-05){lease_note}{sync_note}"
                                    ));
                                }
                            }
                        }
                        Err(pub_err) => {
                            if !tmp_still_pinned(&rescue_tmp_c, rescue_tmp_id).unwrap_or(false)
                                && attempt == 0
                            {
                                drop(rf);
                                continue;
                            }
                            drop(rf);
                            held.disarm_mode_restore();
                            let sync_note = match fsync_dir_fd_strict(dir_fd) {
                                Ok(()) => String::new(),
                                Err(se) => format!("; AND directory fsync failed ({se})"),
                            };
                            bail!(
                                "concurrent edit synced to temporary sibling {rescue_tmp_name} (target restore failed: {restore_err}; conflict publish to {rescue_name} also failed: {pub_err}) (R32 P0-05 / P1-03){lease_note}{sync_note}"
                            );
                        }
                    }
                }
            }
        } else {
            let rescue_name = format!(".{pfx}.recovered-edit-{}", Uuid::new_v4());
            let rescue_c = CString::new(rescue_name.as_bytes())?;
            match atomic_rename_noreplace_in_dir_fd(dir_fd, &rescue_tmp_c, &rescue_c) {
                Ok(()) => {
                    match verify_published_entry_matches_id(
                        dir_fd,
                        &rescue_c,
                        rescue_tmp_id,
                        rf.as_raw_fd(),
                    ) {
                        Ok(true) => {
                            published_name = rescue_name;
                        }
                        Ok(false) => {
                            drop(rf);
                            if attempt == 0 {
                                continue;
                            }
                            held.disarm_mode_restore();
                            let sync_note = match fsync_dir_fd_strict(dir_fd) {
                                Ok(()) => String::new(),
                                Err(se) => format!("; AND directory fsync failed ({se})"),
                            };
                            bail!(
                                "post-publication verification failed for rescued sibling {rescue_name} of {name_str}: published path did not receive pinned rescue inode {rescue_tmp_id:?} on retry (R33 P0-05){lease_note}{sync_note}"
                            );
                        }
                        Err(st_err) => {
                            drop(rf);
                            held.disarm_mode_restore();
                            let sync_note = match fsync_dir_fd_strict(dir_fd) {
                                Ok(()) => String::new(),
                                Err(se) => format!("; AND directory fsync failed ({se})"),
                            };
                            return Err(st_err).context(format!(
                                "failed post-publication verification for rescued sibling {rescue_name} of {name_str} (R33 P0-05){lease_note}{sync_note}"
                            ));
                        }
                    }
                }
                Err(pub_err) => {
                    if !tmp_still_pinned(&rescue_tmp_c, rescue_tmp_id).unwrap_or(false)
                        && attempt == 0
                    {
                        drop(rf);
                        continue;
                    }
                    drop(rf);
                    held.disarm_mode_restore();
                    let sync_note = match fsync_dir_fd_strict(dir_fd) {
                        Ok(()) => String::new(),
                        Err(se) => format!("; AND directory fsync failed ({se})"),
                    };
                    bail!(
                        "concurrent edit synced to temporary sibling {rescue_tmp_name} (conflict publish to {rescue_name} failed: {pub_err}) (R32 P0-05 / P1-03){lease_note}{sync_note}"
                    );
                }
            }
        }
        drop(rf);
        held.disarm_mode_restore();
        if let Err(sync_err) = fsync_dir_fd_strict(dir_fd) {
            bail!(
                "concurrent edit rescued to {published_name} for {name_str} BUT directory fsync failed ({sync_err}) (R32 P1-03 / R33 P1-03){lease_note}"
            );
        }
        return Ok(VerifyUnlinkOutcome::RescuedConcurrentEdit {
            rescued_name: published_name,
            lease_broken: post_lease_broken,
        });
    }

    unreachable!("rescue attempt loop always returns on attempt 0 or 1")
}

/// Held-FD verification and unlink protocol (`R10-02`, `R12` Blocker #2, `R16` Blocker #2/#3):
/// 1. Requires a private Constant transaction sibling name (`.rm-`, `.swap-`, `.quarantine-`, or
///    `.tmp-`) so a shared user-visible path can never be unlinked directly.
/// 2. Opens `name_c` (`O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`), acquires non-blocking
///    advisory `flock(LOCK_EX | LOCK_NB)`, and runs platform open-FD checks:
///    - On Linux filesystems supporting `F_SETLEASE(F_WRLCK)`: kernel-enforced all-UID open-FD
///      exclusion on the *inode* (with `SIGIO` safely handled, RAII `F_UNLCK`, and zero-sleep
///      `F_GETLEASE == F_WRLCK` checked immediately AFTER post-isolation hashing and immediately
///      before & after `unlinkat`). Note that a file lease protects inode opens, not directory
///      entries; directory-entry identity is checked immediately before `unlinkat` via `fstatat`
///      and `fstat` (`st_nlink`), subject to POSIX's lack of atomic `funlinkat`.
///    - On macOS and non-lease Linux filesystems: best-effort user-space defense-in-depth
///      (`st_uid == euid && (st_mode & 0o022) == 0`, advisory `flock`, `fchmod(0o400)` blocking
///      new unprivileged writable opens, and `libproc`/`/proc` descriptor scan). Because POSIX/XNU
///      provides neither `funlinkat` nor cross-UID kernel file leases, fallback scans have OS
///      visibility boundaries (macOS `/System/` & `/usr/libexec/` TCC `EPERM` vnodes and
///      unprivileged Linux foreign-UID `/proc` `EACCES` dirs), cannot exclude an already-open
///      writable FD held by a privileged/excluded process, and cannot make post-unlink rescue
///      crash-atomic across `SIGKILL` once `st_nlink` drops to 0.
///    - On every non-unlink exit (including error exits) after `fchmod(0o400)`, `restore_mode_strict`
///      restores `orig_mode` loudly; across `SIGKILL`, crash recovery restores the journaled
///      `original_mode` before publishing a displaced preimage or recovering `{name}.iso`.
/// 3. Checks pre-read `fstat` (`S_IFREG`, `(dev, ino)`, `st_nlink <= max_links`, optional exact
///    `(size, mtime, mtime_nsec)`, `size <= max_bytes`), runs two full streamed hash passes (plus
///    a frozen pass when `fchmod(0o400)` is applied), runs any retrying FD recheck BEFORE pinning
///    the directory entry, then **quarantines `name_c` non-destructively** to its deterministic,
///    WAL-derivable companion `{name_c}.iso` + `fsync(dir_fd)` BEFORE calling `unlinkat` (`R16`
///    Blocker #3):
///    - Because `{name_c}.iso` is 1-to-1 derivable from the WAL-recorded `name_c`, crash recovery
///      ALWAYS discovers and reconciles an interrupted `{name_c}.iso` (`recover_interrupted_iso_sibling`).
///    - If a concurrent replacement `C` (`(dev, ino) != actual_id` or non-regular) slipped into
///      `name_c` before the rename, `C` is NOT destroyed — it is immediately restored non-replacing
///      back to `name_c`.
///    - While `actual_id` is STILL DURABLY LINKED at `{name_c}.iso`, re-checks `fstat`, exclusive
///      FD/lease guard, and full streamed SHA-256: any concurrent edit is restored directly by
///      renaming the surviving durable inode back (restoring `orig_mode` + `sync_all`) WITHOUT EVER
///      calling `unlinkat`.
///    - Immediately AFTER the post-isolation streamed hash and IMMEDIATELY BEFORE `unlinkat(iso_c)`,
///      executes zero-sleep `fstatat(iso_c) == actual_id` -> `fstat(held)` (`st_nlink == nlink_before`)
///      -> Linux `F_GETLEASE == F_WRLCK` so replacing `iso_c` with `C` during hashing cannot unlink `C`.
#[cfg(unix)]
#[derive(Clone, Debug, PartialEq, Eq)]
enum VerifyUnlinkLocation {
    /// Entry was never isolated (or was already restored cleanly back to `name_c`).
    AtName,
    /// Entry was moved to `iso_name` and was NOT restored back to `name_c`.
    AtIso(String),
    /// Entry remains preserved at `iso_name` after direct restoration to `restore_c` already
    /// failed; outer callers MUST report `iso_name` without retrying the same failed rename (`R32` P1-03).
    PreservedAtIsoNoRetry(String),
    /// Entry was already preserved at another pathname, concurrently replaced/removed, or
    /// already unlinked from `iso_c`; outer callers MUST NOT move `name_c` or `iso_c` back to
    /// the live target (`R31` P0-C / `R32` P1-03).
    AlreadyDisposed,
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn verify_and_unlink_regular_held_fd_inner(
    dir_fd: libc::c_int,
    name_c: &std::ffi::CString,
    restore_c: Option<&std::ffi::CString>,
    pfx: &str,
    expected_dev_ino: Option<(u64, u64)>,
    expected_size_mtime: Option<(u64, i64, i64)>,
    expected_sha256: &str,
    max_bytes: u64,
    max_links: u64,
    hooks: VerifyUnlinkHooks<'_>,
) -> Result<VerifyUnlinkOutcome> {
    let mut _loc = VerifyUnlinkLocation::AtName;
    verify_and_unlink_regular_held_fd_tracking(
        dir_fd,
        name_c,
        restore_c,
        pfx,
        expected_dev_ino,
        expected_size_mtime,
        expected_sha256,
        max_bytes,
        max_links,
        hooks,
        &mut _loc,
    )
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn verify_and_unlink_regular_held_fd_detailed(
    dir_fd: libc::c_int,
    name_c: &std::ffi::CString,
    restore_c: Option<&std::ffi::CString>,
    pfx: &str,
    expected_dev_ino: Option<(u64, u64)>,
    expected_size_mtime: Option<(u64, i64, i64)>,
    expected_sha256: &str,
    max_bytes: u64,
    max_links: u64,
    hooks: VerifyUnlinkHooks<'_>,
) -> std::result::Result<
    (VerifyUnlinkOutcome, VerifyUnlinkLocation),
    (anyhow::Error, VerifyUnlinkLocation),
> {
    let mut loc = VerifyUnlinkLocation::AtName;
    match verify_and_unlink_regular_held_fd_tracking(
        dir_fd,
        name_c,
        restore_c,
        pfx,
        expected_dev_ino,
        expected_size_mtime,
        expected_sha256,
        max_bytes,
        max_links,
        hooks,
        &mut loc,
    ) {
        Ok(outcome) => Ok((outcome, loc)),
        Err(e) => Err((e, loc)),
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn verify_and_unlink_regular_held_fd_tracking(
    dir_fd: libc::c_int,
    name_c: &std::ffi::CString,
    restore_c: Option<&std::ffi::CString>,
    pfx: &str,
    expected_dev_ino: Option<(u64, u64)>,
    expected_size_mtime: Option<(u64, i64, i64)>,
    expected_sha256: &str,
    max_bytes: u64,
    max_links: u64,
    hooks: VerifyUnlinkHooks<'_>,
    loc: &mut VerifyUnlinkLocation,
) -> Result<VerifyUnlinkOutcome> {
    *loc = VerifyUnlinkLocation::AtName;
    use std::ffi::CString;
    use std::io::{Seek, SeekFrom};
    use std::os::unix::io::{AsRawFd, FromRawFd};

    let name_str = name_c
        .to_str()
        .map_err(|_| anyhow!("non-UTF-8 sibling name in held-FD verification"))?;
    if !name_str.starts_with('.')
        || !(name_str.contains(".rm-")
            || name_str.contains(".swap-")
            || name_str.contains(".quarantine-")
            || name_str.contains(".tmp-")
            || name_str.starts_with(".constant-comp-"))
    {
        bail!("refusing held-FD unlink on non-private directory entry {name_str}");
    }

    let raw_fd = unsafe {
        libc::openat(
            dir_fd,
            name_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(VerifyUnlinkOutcome::AlreadyAbsent);
        }
        if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
            return Ok(VerifyUnlinkOutcome::MismatchBeforeUnlink);
        }
        return Err(err).context("failed to open entry for held-FD verification");
    }
    let f = unsafe { File::from_raw_fd(raw_fd) };

    let mut st_before: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(f.as_raw_fd(), &mut st_before) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to fstat entry before held-FD verification");
    }
    if (st_before.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Ok(VerifyUnlinkOutcome::MismatchBeforeUnlink);
    }
    #[allow(clippy::unnecessary_cast)]
    let actual_id = (st_before.st_dev as u64, st_before.st_ino as u64);
    if expected_dev_ino.is_some_and(|exp| exp != actual_id) {
        return Ok(VerifyUnlinkOutcome::DifferentInode);
    }
    #[allow(clippy::unnecessary_cast)]
    let nlink_before = st_before.st_nlink as u64;
    let min_links = hooks.min_links.unwrap_or(1).max(1);
    if nlink_before < min_links || nlink_before > max_links {
        return Ok(VerifyUnlinkOutcome::MismatchBeforeUnlink);
    }
    #[allow(clippy::unnecessary_cast)]
    let expected_size = st_before.st_size as u64;
    if let Some((exp_sz, exp_mt, exp_mtn)) = expected_size_mtime
        && (expected_size != exp_sz
            || st_before.st_mtime != exp_mt
            || st_before.st_mtime_nsec != exp_mtn)
    {
        return Ok(VerifyUnlinkOutcome::MismatchBeforeUnlink);
    }
    if expected_size > max_bytes {
        bail!(
            "file size ({expected_size} bytes) exceeds ownership verification bound ({max_bytes} bytes)"
        );
    }
    let orig_mode = st_before.st_mode & 0o7777;

    #[cfg(test)]
    let skip_open_fd_check = hooks.skip_open_fd_check_for_test;
    #[cfg(not(test))]
    let skip_open_fd_check = false;

    // Acquire cooperative flock AND verify zero other open FDs exist on this inode BEFORE reading
    // or calling `unlinkat` (`R10-02` & R12 Blocker #2)!
    let mut held = match acquire_exclusive_fd_guard(f, &st_before, skip_open_fd_check) {
        Ok(h) => h,
        Err(reason) => return Ok(VerifyUnlinkOutcome::BusyRetryable(reason)),
    };

    let stream_hash = |file: &mut File, hook: Option<&dyn Fn()>| -> Result<(String, u64)> {
        let mut hasher = Sha256Hasher::new();
        let mut buf = [0u8; STREAM_BUF_BYTES];
        let mut total = 0u64;
        let mut fired = false;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > max_bytes {
                bail!("file grew past ownership verification bound ({max_bytes} bytes)");
            }
            hasher.update(&buf[..n]);
            if !fired && let Some(cb) = hook {
                fired = true;
                cb();
            }
        }
        Ok((hasher.finalize(), total))
    };

    let stat_unchanged = |a: &libc::stat, b: &libc::stat| -> bool {
        #[allow(clippy::unnecessary_cast)]
        let ok = a.st_dev == b.st_dev
            && a.st_ino == b.st_ino
            && a.st_size == b.st_size
            && a.st_mtime == b.st_mtime
            && a.st_mtime_nsec == b.st_mtime_nsec
            && a.st_ctime == b.st_ctime
            && a.st_ctime_nsec == b.st_ctime_nsec
            && (b.st_nlink as u64) == (a.st_nlink as u64);
        ok
    };

    // Pass 1
    let (sha1, total1) = stream_hash(&mut held.file, hooks.pass1_hook)?;
    if total1 != expected_size || !sha1.eq_ignore_ascii_case(expected_sha256) {
        return Ok(VerifyUnlinkOutcome::MismatchBeforeUnlink);
    }
    let mut st_after1: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(held.file.as_raw_fd(), &mut st_after1) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to post-pass-1 fstat during held-FD verification");
    }
    if !stat_unchanged(&st_before, &st_after1) {
        return Ok(VerifyUnlinkOutcome::MismatchBeforeUnlink);
    }

    // Pass 2 (all non-empty files, zero arbitrary 64 MiB cutoff!)
    if expected_size > 0 {
        held.file.seek(SeekFrom::Start(0))?;
        let (sha2, total2) = stream_hash(&mut held.file, hooks.pass2_hook)?;
        if total2 != expected_size || !sha2.eq_ignore_ascii_case(expected_sha256) {
            return Ok(VerifyUnlinkOutcome::MismatchBeforeUnlink);
        }
        let mut st_after2: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(held.file.as_raw_fd(), &mut st_after2) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed to post-pass-2 fstat during held-FD verification");
        }
        if !stat_unchanged(&st_before, &st_after2) {
            return Ok(VerifyUnlinkOutcome::MismatchBeforeUnlink);
        }
    }

    // When no kernel write lease is active (macOS, or Linux `/proc` fallback) and we are about to
    // drop the LAST hard link (`nlink_before == 1`), freeze the private sibling read-only
    // (`fchmod(0o400)`), re-scan open FDs AFTER the barrier, and re-verify content WHILE STILL
    // LINKED. Every non-unlink exit (including ALL error exits) strictly runs `restore_mode_strict`
    // so any `fchmod` restoration failure is ALWAYS surfaced loudly (`R15` Blocker #2)!
    let mut st_frozen = st_before;
    let applied_ro_barrier = nlink_before == 1 && !skip_open_fd_check && !held.has_kernel_lease();
    if applied_ro_barrier && let Err(reason) = held.freeze_read_only(orig_mode) {
        return Ok(VerifyUnlinkOutcome::BusyRetryable(reason));
    }

    enum PreQuarantineStep {
        Quarantined(String, CString),
        Early(VerifyUnlinkOutcome),
    }
    let pre_quarantine: Result<PreQuarantineStep> = (|| {
        if applied_ro_barrier {
            if let Some(reason) = recheck_exclusive_fd_before_unlink(&held, &st_before, false) {
                return Ok(PreQuarantineStep::Early(
                    VerifyUnlinkOutcome::BusyRetryable(reason),
                ));
            }
            if unsafe { libc::fstat(held.file.as_raw_fd(), &mut st_frozen) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .context("failed to fstat frozen entry before held-FD unlink");
            }
            #[allow(clippy::unnecessary_cast)]
            let frozen_ok = st_frozen.st_dev == st_before.st_dev
                && st_frozen.st_ino == st_before.st_ino
                && st_frozen.st_size == st_before.st_size
                && st_frozen.st_mtime == st_before.st_mtime
                && st_frozen.st_mtime_nsec == st_before.st_mtime_nsec
                && (st_frozen.st_nlink as u64) == nlink_before
                && (st_frozen.st_mode & 0o7777) == 0o400;
            if !frozen_ok {
                return Ok(PreQuarantineStep::Early(
                    VerifyUnlinkOutcome::MismatchBeforeUnlink,
                ));
            }
            held.file.seek(SeekFrom::Start(0))?;
            let (sha_frozen, total_frozen) = stream_hash(&mut held.file, None)?;
            if total_frozen != expected_size || !sha_frozen.eq_ignore_ascii_case(expected_sha256) {
                return Ok(PreQuarantineStep::Early(
                    VerifyUnlinkOutcome::MismatchBeforeUnlink,
                ));
            }
        }

        // R14 Blocker #3: Run any potentially sleeping/retrying FD-exclusion recheck BEFORE
        // pinning the directory entry, then execute `fstatat` -> `fstat` -> (Linux zero-sleep
        // `F_GETLEASE`) -> non-destructive quarantine rename back-to-back with ZERO intervening sleeps!
        if let Some(reason) =
            recheck_exclusive_fd_before_unlink(&held, &st_frozen, skip_open_fd_check)
        {
            return Ok(PreQuarantineStep::Early(
                VerifyUnlinkOutcome::BusyRetryable(reason),
            ));
        }

        let mut dir_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd,
                name_c.as_ptr(),
                &mut dir_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(PreQuarantineStep::Early(
                    VerifyUnlinkOutcome::MismatchBeforeUnlink,
                ));
            }
            return Err(err).context("failed to fstatat entry before held-FD unlink");
        }
        #[allow(clippy::unnecessary_cast)]
        if (dir_st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || (dir_st.st_dev as u64, dir_st.st_ino as u64) != actual_id
        {
            return Ok(PreQuarantineStep::Early(
                VerifyUnlinkOutcome::MismatchBeforeUnlink,
            ));
        }
        let mut st_pre_unlink: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(held.file.as_raw_fd(), &mut st_pre_unlink) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed to re-fstat entry immediately before held-FD unlink");
        }
        if !stat_unchanged(&st_frozen, &st_pre_unlink)
            || (applied_ro_barrier && (st_pre_unlink.st_mode & 0o7777) != 0o400)
        {
            return Ok(PreQuarantineStep::Early(
                VerifyUnlinkOutcome::MismatchBeforeUnlink,
            ));
        }
        #[cfg(target_os = "linux")]
        if held.has_kernel_lease()
            && !skip_open_fd_check
            && unsafe { libc::fcntl(held.file.as_raw_fd(), libc::F_GETLEASE) } != libc::F_WRLCK
        {
            return Ok(PreQuarantineStep::Early(
                VerifyUnlinkOutcome::BusyRetryable(
                    "exclusive kernel file lease was broken by a concurrent opener",
                ),
            ));
        }

        if let Some(cb) = hooks.pre_unlink_hook {
            cb();
        }
        let had_pre_commit_gate = hooks.pre_commit_gate.is_some();
        if let Some(gate) = hooks.pre_commit_gate
            && !gate()?
        {
            return Ok(PreQuarantineStep::Early(VerifyUnlinkOutcome::AbortedByGate));
        }
        // R30 P0-03 / R32 P0-05: Unconditionally re-verify `name_c` pathname identity AND held-FD
        // stability immediately BEFORE isolating `name_c -> iso_c` so a concurrent replacement
        // installed before isolation is NEVER moved into `.iso`!
        let mut post_dir_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd,
                name_c.as_ptr(),
                &mut post_dir_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(PreQuarantineStep::Early(if had_pre_commit_gate {
                    VerifyUnlinkOutcome::AlreadyAbsent
                } else {
                    VerifyUnlinkOutcome::MismatchBeforeUnlink
                }));
            }
            return Err(err).context("failed to re-fstatat entry immediately before isolation");
        }
        #[allow(clippy::unnecessary_cast)]
        if (post_dir_st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || (post_dir_st.st_dev as u64, post_dir_st.st_ino as u64) != actual_id
        {
            return Ok(PreQuarantineStep::Early(if had_pre_commit_gate {
                VerifyUnlinkOutcome::DifferentInode
            } else {
                VerifyUnlinkOutcome::MismatchBeforeUnlink
            }));
        }
        let mut post_fd_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(held.file.as_raw_fd(), &mut post_fd_st) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed to re-fstat held FD immediately before isolation");
        }
        if !stat_unchanged(&st_frozen, &post_fd_st)
            || (applied_ro_barrier && (post_fd_st.st_mode & 0o7777) != 0o400)
        {
            return Ok(PreQuarantineStep::Early(
                VerifyUnlinkOutcome::MismatchBeforeUnlink,
            ));
        }

        // R16 Blocker #3 / R32 P1-01: Non-destructive quarantine rename to the deterministic,
        // WAL-derivable companion `{name_str}.iso` (or `{name_str}.iso2` when isolating a `.rm-*`
        // quarantine file whose primary `.iso` companion is already occupied by an unrelated inode!)
        // + `fsync(dir_fd)` BEFORE `unlinkat`! If `name_str` already ends with `.iso`/`.iso2`,
        // verify in place without double-suffixing.
        let already_isolated = name_str.ends_with(".iso") || name_str.ends_with(".iso2");
        let (iso_name, iso_c) = if already_isolated {
            (name_str.to_string(), name_c.clone())
        } else {
            let n = format!("{name_str}.iso");
            let c = CString::new(n.as_bytes())?;
            match atomic_rename_noreplace_in_dir_fd(dir_fd, name_c, &c) {
                Ok(()) => (n, c),
                Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {
                    return Ok(PreQuarantineStep::Early(
                        VerifyUnlinkOutcome::MismatchBeforeUnlink,
                    ));
                }
                Err(err)
                    if err.raw_os_error() == Some(libc::EEXIST)
                        && name_str.starts_with('.')
                        && name_str.contains(".rm-") =>
                {
                    // R32 P1-01 Row 2: If `.rm-*.iso` is occupied by a DIFFERENT unrelated inode,
                    // isolate our verified `.rm-*` into the deterministic secondary companion
                    // `{name_str}.iso2` without touching the unrelated occupant at `.rm-*.iso`!
                    let mut occ_st: libc::stat = unsafe { std::mem::zeroed() };
                    #[allow(clippy::unnecessary_cast)]
                    let occ_is_foreign = unsafe {
                        libc::fstatat(dir_fd, c.as_ptr(), &mut occ_st, libc::AT_SYMLINK_NOFOLLOW)
                    } == 0
                        && (occ_st.st_dev as u64, occ_st.st_ino as u64) != actual_id;
                    if !occ_is_foreign {
                        return Err(err).context(format!(
                            "failed to quarantine verified entry {name_str} to {n} before held-FD unlink"
                        ));
                    }
                    let n2 = format!("{name_str}.iso2");
                    let c2 = CString::new(n2.as_bytes())?;
                    if let Err(err2) = atomic_rename_noreplace_in_dir_fd(dir_fd, name_c, &c2) {
                        if err2.raw_os_error() == Some(libc::ENOENT) {
                            return Ok(PreQuarantineStep::Early(
                                VerifyUnlinkOutcome::MismatchBeforeUnlink,
                            ));
                        }
                        return Err(err2).context(format!(
                            "failed to quarantine verified entry {name_str} to fallback companion {n2} (primary {n} occupied by unrelated inode; R32 P1-01)"
                        ));
                    }
                    (n2, c2)
                }
                Err(err) => {
                    return Err(err).context(format!(
                        "failed to quarantine verified entry {name_str} to {n} before held-FD unlink"
                    ));
                }
            }
        };
        Ok(PreQuarantineStep::Quarantined(iso_name, iso_c))
    })();

    let (iso_name, iso_c) = match pre_quarantine {
        Ok(PreQuarantineStep::Quarantined(n, c)) => (n, c),
        Ok(PreQuarantineStep::Early(early_outcome)) => {
            if is_held_zero_link(&held) {
                *loc = VerifyUnlinkLocation::AlreadyDisposed;
                let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                    dir_fd,
                    &mut held,
                    orig_mode,
                    expected_size,
                    expected_sha256,
                    restore_c,
                    pfx,
                    name_str,
                    name_str,
                    false,
                    false,
                );
                drop(held);
                return match rescue_res {
                    Ok(out @ VerifyUnlinkOutcome::RescuedConcurrentEdit { .. }) => Ok(out),
                    Ok(_) => Ok(early_outcome),
                    Err(re) => Err(re),
                };
            }
            held.restore_mode_strict()?;
            return Ok(early_outcome);
        }
        Err(err) => {
            if is_held_zero_link(&held) {
                *loc = VerifyUnlinkLocation::AlreadyDisposed;
                let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                    dir_fd,
                    &mut held,
                    orig_mode,
                    expected_size,
                    expected_sha256,
                    restore_c,
                    pfx,
                    name_str,
                    name_str,
                    false,
                    false,
                );
                drop(held);
                let rescue_note = match rescue_res {
                    Ok(VerifyUnlinkOutcome::RescuedConcurrentEdit { rescued_name, .. }) => {
                        format!(
                            "; AND concurrent zero-link edit rescued to {rescued_name} (R33 P0-05)"
                        )
                    }
                    Ok(_) => String::new(),
                    Err(re) => format!("; AND zero-link rescue failed ({re:#}) (R33 P0-05)"),
                };
                return if rescue_note.is_empty() {
                    Err(err)
                } else {
                    Err(err).context(format!("pre-isolation failure for {name_str}{rescue_note}"))
                };
            }
            if let Err(mode_err) = held.restore_mode_strict() {
                return Err(err).context(format!(
                    "AND failed to restore original mode after read-only barrier ({mode_err})"
                ));
            }
            return Err(err);
        }
    };
    let already_isolated = name_str.ends_with(".iso") || name_str.ends_with(".iso2");
    if !already_isolated {
        *loc = VerifyUnlinkLocation::AtIso(iso_name.clone());
    }

    if !already_isolated && let Err(sync_err) = fsync_dir_fd_strict(dir_fd) {
        if is_held_zero_link(&held) {
            *loc = VerifyUnlinkLocation::AlreadyDisposed;
            let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                dir_fd,
                &mut held,
                orig_mode,
                expected_size,
                expected_sha256,
                restore_c,
                pfx,
                name_str,
                &iso_name,
                false,
                false,
            );
            drop(held);
            let rescue_note = match rescue_res {
                Ok(VerifyUnlinkOutcome::RescuedConcurrentEdit { rescued_name, .. }) => {
                    format!("; AND concurrent zero-link edit rescued to {rescued_name} (R33 P0-05)")
                }
                Ok(_) => String::new(),
                Err(re) => format!("; AND zero-link rescue failed ({re:#}) (R33 P0-05)"),
            };
            return Err(sync_err).context(format!(
                "failed to fsync directory after quarantining {name_str} to {iso_name}{rescue_note}"
            ));
        }
        if let Err(mode_err) = held.restore_mode_strict() {
            return Err(sync_err).context(format!(
                "quarantined sibling {iso_name} left durable on disk AND mode restoration failed ({mode_err})"
            ));
        }
        return Err(sync_err).context(format!(
            "failed to fsync directory after quarantining {name_str} to {iso_name}; entry preserved at {iso_name}"
        ));
    }
    #[cfg(test)]
    if let Some(cb) = hooks.after_iso_rename_hook {
        cb();
    }

    // R32 P0-03: Strict helper confirming `iso_c` STILL points to our exact verified `actual_id`
    // immediately before moving `iso_c` to `name_c`, `restore_c`, or `.recovered-edit-*`!
    let iso_holds_actual_id = || -> std::result::Result<bool, std::io::Error> {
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
    };
    let restore_iso_to_name_checked =
        |loc: &mut VerifyUnlinkLocation| -> std::result::Result<(), String> {
            if already_isolated {
                return Ok(());
            }
            match iso_holds_actual_id() {
                Ok(true) => match atomic_rename_noreplace_in_dir_fd(dir_fd, &iso_c, name_c) {
                    Ok(()) => {
                        *loc = VerifyUnlinkLocation::AtName;
                        Ok(())
                    }
                    Err(re) => Err(format!("{re}")),
                },
                Ok(false) => {
                    *loc = VerifyUnlinkLocation::AlreadyDisposed;
                    Err(format!(
                        "{iso_name} no longer holds verified inode {actual_id:?}; refusing unverified restore to {name_str} (R32 P0-03)"
                    ))
                }
                Err(se) => Err(format!(
                    "failed re-stating {iso_name} before restoring to {name_str} ({se})"
                )),
            }
        };

    let format_restore_fail_note = |cur_loc: &VerifyUnlinkLocation, re: &str| -> String {
        if *cur_loc == VerifyUnlinkLocation::AlreadyDisposed {
            format!("; isolated original no longer present at {iso_name} ({re})")
        } else {
            format!("; entry preserved at {iso_name} because restore failed ({re})")
        }
    };

    // Post-quarantine check 1: Confirm `iso_c` actually holds our verified inode `actual_id`!
    // R22 §2.3 / R32 P0-05: Distinguish real `fstatat` OS I/O errors (`EIO` etc.) from a verified
    // identity mismatch (`iso_st != actual_id`), and ALWAYS verify `iso_holds_actual_id()` BEFORE
    // moving `iso_c -> name_c` (never renaming an unverified foreign occupant into `name_c`!).
    let mut iso_st: libc::stat = unsafe { std::mem::zeroed() };
    let iso_fstatat_err: Option<std::io::Error> = {
        #[cfg(test)]
        let injected = if hooks.inject_post_iso_fstatat_eio_for_test {
            Some(std::io::Error::from_raw_os_error(libc::EIO))
        } else {
            None
        };
        #[cfg(not(test))]
        let injected: Option<std::io::Error> = None;
        if let Some(e) = injected {
            Some(e)
        } else if unsafe {
            libc::fstatat(
                dir_fd,
                iso_c.as_ptr(),
                &mut iso_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            Some(std::io::Error::last_os_error())
        } else {
            None
        }
    };
    if let Some(stat_err) = iso_fstatat_err {
        let mode_res = held.restore_mode_strict();
        let is_enoent = stat_err.raw_os_error() == Some(libc::ENOENT);
        if is_enoent {
            *loc = VerifyUnlinkLocation::AlreadyDisposed;
            let mut cur_fd_st: libc::stat = unsafe { std::mem::zeroed() };
            let fd_unlinked = unsafe { libc::fstat(held.file.as_raw_fd(), &mut cur_fd_st) } == 0
                && cur_fd_st.st_nlink == 0;
            if fd_unlinked {
                let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                    dir_fd,
                    &mut held,
                    orig_mode,
                    expected_size,
                    expected_sha256,
                    restore_c,
                    pfx,
                    name_str,
                    &iso_name,
                    false,
                    false,
                );
                drop(held);
                return rescue_res;
            }
        }
        drop(held);
        let restore_res = if is_enoent {
            Ok(())
        } else {
            restore_iso_to_name_checked(loc)
        };
        let sync_res = fsync_dir_fd_strict(dir_fd);
        let mut ctx = String::new();
        if let Err(me) = mode_res {
            ctx.push_str(&format!("; mode restore failed ({me})"));
        }
        if let Err(re) = restore_res {
            ctx.push_str(&format_restore_fail_note(loc, &re));
        }
        if let Err(se) = sync_res {
            ctx.push_str(&format!("; directory fsync failed ({se})"));
        }
        let loc_summary = if *loc == VerifyUnlinkLocation::AlreadyDisposed {
            "isolated original no longer present at quarantine"
        } else {
            "preserved discoverable on disk"
        };
        return Err(stat_err).context(format!(
            "post-isolation fstatat error verifying {iso_name} ({loc_summary}; R22 §2.3 / R30 P1-02 / R32 P0-05){ctx}"
        ));
    }
    #[allow(clippy::unnecessary_cast)]
    let iso_is_our_inode = (iso_st.st_mode & libc::S_IFMT) == libc::S_IFREG
        && (iso_st.st_dev as u64, iso_st.st_ino as u64) == actual_id;
    if !iso_is_our_inode {
        // R32 P0-05: `iso_c` holds a DIFFERENT inode (concurrent replacement!), NOT our verified
        // object! NEVER move an unverified foreign occupant from `iso_c` into `name_c`! Leave
        // `iso_c` untouched, and if our held original inode was unlinked (`nlink == 0`) rescue
        // genuine edits via `rescue_held_fd_if_changed_in_dir_fd` (without republishing unchanged)!
        *loc = VerifyUnlinkLocation::AlreadyDisposed;
        let mode_res = held.restore_mode_strict();
        let mut cur_fd_st: libc::stat = unsafe { std::mem::zeroed() };
        let fd_unlinked = unsafe { libc::fstat(held.file.as_raw_fd(), &mut cur_fd_st) } == 0
            && cur_fd_st.st_nlink == 0;
        if fd_unlinked {
            let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                dir_fd,
                &mut held,
                orig_mode,
                expected_size,
                expected_sha256,
                restore_c,
                pfx,
                name_str,
                &iso_name,
                false,
                false,
            );
            drop(held);
            return rescue_res;
        }
        drop(held);
        let sync_res = fsync_dir_fd_strict(dir_fd);
        if mode_res.is_err() || sync_res.is_err() {
            let mut ctx = String::new();
            if let Err(me) = mode_res {
                ctx.push_str(&format!("; mode restore failed ({me})"));
            }
            if let Err(se) = sync_res {
                ctx.push_str(&format!("; directory fsync failed ({se})"));
            }
            bail!(
                "concurrent replacement detected at {iso_name}; left unrelated occupant untouched (R32 P0-05){ctx}"
            );
        }
        return Ok(VerifyUnlinkOutcome::MismatchBeforeUnlink);
    }
    #[cfg(test)]
    if let Some(cb) = hooks.after_iso_verify_before_hash_hook {
        cb();
    }

    // Post-quarantine check 2 (WHILE `actual_id` IS STILL DURABLY LINKED AT `iso_c`!):
    // Now that `name_c` is detached from `actual_id`, re-verify `fstat`, exclusive FD/lease guard,
    // and full streamed SHA-256 BEFORE `unlinkat`!
    // R21 §2.3: Distinguish real I/O errors (`fstat` / `seek` / `stream_hash` Err) from verified
    // content edits — an I/O error MUST preserve the journal under its discoverable `name_c` or
    // `iso_c` pathname (NEVER rename to an undiscoverable random `.recovered-edit-*` name!).
    let mut st_iso: libc::stat = unsafe { std::mem::zeroed() };
    let iso_fstat_err: Option<anyhow::Error> =
        if unsafe { libc::fstat(held.file.as_raw_fd(), &mut st_iso) } != 0 {
            Some(
                anyhow::Error::from(std::io::Error::last_os_error())
                    .context(format!("post-isolation fstat failed on {iso_name}")),
            )
        } else {
            None
        };
    #[cfg_attr(not(test), allow(unused_mut))]
    let mut iso_busy_reason =
        recheck_exclusive_fd_before_unlink(&held, &st_frozen, skip_open_fd_check);
    #[cfg(test)]
    if iso_busy_reason.is_none() && TEST_LATE_CONTENTION_AFTER_ISO_ONCE.replace(false) {
        iso_busy_reason = Some("injected late post-disposition contention (R28 P0-03)");
    }
    let mut iso_io_err: Option<anyhow::Error> = iso_fstat_err;
    #[cfg(test)]
    if iso_io_err.is_none() && hooks.inject_post_iso_io_err_for_test {
        iso_io_err = Some(anyhow!("injected post-isolation read EIO on {iso_name}"));
    }
    let iso_meta_ok = if iso_io_err.is_none() {
        #[allow(clippy::unnecessary_cast)]
        let ok = (st_iso.st_nlink as u64) == nlink_before
            && st_iso.st_size == st_before.st_size
            && st_iso.st_mtime == st_before.st_mtime
            && st_iso.st_mtime_nsec == st_before.st_mtime_nsec
            && (!applied_ro_barrier || (st_iso.st_mode & 0o7777) == 0o400);
        ok
    } else {
        false
    };
    let iso_content_ok = if iso_io_err.is_none() && iso_meta_ok {
        match held.file.seek(SeekFrom::Start(0)) {
            Ok(_) => match stream_hash(&mut held.file, None) {
                Ok((sha_iso, total_iso)) => {
                    total_iso == expected_size && sha_iso.eq_ignore_ascii_case(expected_sha256)
                }
                Err(e) => {
                    iso_io_err = Some(
                        e.context(format!("post-isolation streamed hash failed on {iso_name}")),
                    );
                    false
                }
            },
            Err(e) => {
                iso_io_err = Some(
                    anyhow::Error::from(e)
                        .context(format!("post-isolation seek failed on {iso_name}")),
                );
                false
            }
        }
    } else {
        false
    };

    if let Some(io_err) = iso_io_err {
        if is_held_zero_link(&held) {
            *loc = VerifyUnlinkLocation::AlreadyDisposed;
            let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                dir_fd,
                &mut held,
                orig_mode,
                expected_size,
                expected_sha256,
                restore_c,
                pfx,
                name_str,
                &iso_name,
                false,
                false,
            );
            drop(held);
            let rescue_note = match rescue_res {
                Ok(VerifyUnlinkOutcome::RescuedConcurrentEdit { rescued_name, .. }) => {
                    format!("; AND concurrent zero-link edit rescued to {rescued_name} (R33 P0-05)")
                }
                Ok(_) => String::new(),
                Err(re) => format!("; AND zero-link rescue failed ({re:#}) (R33 P0-05)"),
            };
            return Err(io_err).context(format!(
                "post-isolation I/O error verifying {name_str} (isolated original zero-link; R21 §2.3 / R33 P0-05){rescue_note}"
            ));
        }
        let mode_res = held.restore_mode_strict();
        drop(held);
        let restore_res = restore_iso_to_name_checked(loc);
        let sync_res = fsync_dir_fd_strict(dir_fd);
        let mut ctx = String::new();
        if let Err(me) = mode_res {
            ctx.push_str(&format!("; mode restore failed ({me})"));
        }
        if let Err(re) = restore_res {
            ctx.push_str(&format_restore_fail_note(loc, &re));
        }
        if let Err(se) = sync_res {
            ctx.push_str(&format!("; directory fsync failed ({se})"));
        }
        let loc_summary = if *loc == VerifyUnlinkLocation::AlreadyDisposed {
            "isolated original no longer present at quarantine"
        } else {
            "preserved discoverable on disk"
        };
        return Err(io_err).context(format!(
            "post-isolation I/O error verifying {name_str} ({loc_summary}; R21 §2.3 / R30 P1-02 / R32 P1-03){ctx}"
        ));
    }

    if !iso_meta_ok || !iso_content_ok {
        // Concurrent edit detected WHILE the inode is STILL held open!
        // Restore original permissions + sync_all, then keep `held` open across non-replacing
        // publication AND post-publication identity verification (`R33` P0-05) so if `iso_c`
        // vanishes right before rename we still rescue the edited bytes from `held`!
        held.restore_mode_strict()?;
        held.file.sync_all()?;
        if !iso_holds_actual_id().with_context(|| {
            format!("failed re-stating {iso_name} before restoring concurrent edit (R32 P0-03)")
        })? {
            *loc = VerifyUnlinkLocation::AlreadyDisposed;
            if is_held_zero_link(&held) {
                let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                    dir_fd,
                    &mut held,
                    orig_mode,
                    expected_size,
                    expected_sha256,
                    restore_c,
                    pfx,
                    name_str,
                    &iso_name,
                    false,
                    false,
                );
                drop(held);
                return rescue_res;
            }
            drop(held);
            let sync_note = match fsync_dir_fd_strict(dir_fd) {
                Ok(()) => String::new(),
                Err(se) => format!("; AND directory fsync failed ({se})"),
            };
            bail!(
                "isolated sibling {iso_name} no longer holds pinned inode {actual_id:?} during concurrent-edit recovery; refusing to promote unrelated occupant into destination (R32 P0-03){sync_note}"
            );
        }
        let published_name: String;
        if let Some(dest_c) = restore_c {
            match atomic_rename_noreplace_in_dir_fd(dir_fd, &iso_c, dest_c) {
                Ok(()) => {
                    if !verify_published_entry_matches_id(
                        dir_fd,
                        dest_c,
                        actual_id,
                        held.file.as_raw_fd(),
                    )
                    .unwrap_or(false)
                    {
                        *loc = VerifyUnlinkLocation::AlreadyDisposed;
                        if is_held_zero_link(&held) {
                            let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                                dir_fd,
                                &mut held,
                                orig_mode,
                                expected_size,
                                expected_sha256,
                                None,
                                pfx,
                                name_str,
                                &iso_name,
                                false,
                                false,
                            );
                            drop(held);
                            return rescue_res;
                        }
                        drop(held);
                        bail!(
                            "post-publication check failed restoring concurrent edit of {name_str} from {iso_name} (R33 P0-05)"
                        );
                    }
                    published_name = dest_c.to_string_lossy().into_owned();
                    *loc = VerifyUnlinkLocation::AlreadyDisposed;
                }
                Err(restore_err) => {
                    if is_held_zero_link(&held) {
                        *loc = VerifyUnlinkLocation::AlreadyDisposed;
                        let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                            dir_fd,
                            &mut held,
                            orig_mode,
                            expected_size,
                            expected_sha256,
                            restore_c,
                            pfx,
                            name_str,
                            &iso_name,
                            false,
                            false,
                        );
                        drop(held);
                        return rescue_res;
                    }
                    let rescue_name = format!(".{pfx}.recovered-edit-{}", Uuid::new_v4());
                    let rescue_c = CString::new(rescue_name.as_bytes())?;
                    match atomic_rename_noreplace_in_dir_fd(dir_fd, &iso_c, &rescue_c) {
                        Ok(()) => {
                            if !verify_published_entry_matches_id(
                                dir_fd,
                                &rescue_c,
                                actual_id,
                                held.file.as_raw_fd(),
                            )
                            .unwrap_or(false)
                                && is_held_zero_link(&held)
                            {
                                *loc = VerifyUnlinkLocation::AlreadyDisposed;
                                let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                                    dir_fd,
                                    &mut held,
                                    orig_mode,
                                    expected_size,
                                    expected_sha256,
                                    None,
                                    pfx,
                                    name_str,
                                    &iso_name,
                                    false,
                                    false,
                                );
                                drop(held);
                                return rescue_res;
                            }
                            drop(held);
                            *loc = VerifyUnlinkLocation::AlreadyDisposed;
                            let sync_note = match fsync_dir_fd_strict(dir_fd) {
                                Ok(()) => String::new(),
                                Err(se) => format!("; AND directory fsync failed ({se})"),
                            };
                            bail!(
                                "concurrent post-verification edit preserved at {rescue_name} (original inode never unlinked) because restore to target failed ({restore_err}){sync_note}"
                            );
                        }
                        Err(pub_err) => {
                            if is_held_zero_link(&held) {
                                *loc = VerifyUnlinkLocation::AlreadyDisposed;
                                let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                                    dir_fd,
                                    &mut held,
                                    orig_mode,
                                    expected_size,
                                    expected_sha256,
                                    None,
                                    pfx,
                                    name_str,
                                    &iso_name,
                                    false,
                                    false,
                                );
                                drop(held);
                                return rescue_res;
                            }
                            drop(held);
                            *loc = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.clone());
                            let sync_note = match fsync_dir_fd_strict(dir_fd) {
                                Ok(()) => String::new(),
                                Err(se) => format!("; AND directory fsync failed ({se})"),
                            };
                            bail!(
                                "concurrent post-verification edit preserved at {iso_name} (original inode never unlinked; target restore failed: {restore_err}; rename to {rescue_name} also failed: {pub_err}){sync_note}"
                            );
                        }
                    }
                }
            }
        } else {
            let rescue_name = format!(".{pfx}.recovered-edit-{}", Uuid::new_v4());
            let rescue_c = CString::new(rescue_name.as_bytes())?;
            match atomic_rename_noreplace_in_dir_fd(dir_fd, &iso_c, &rescue_c) {
                Ok(()) => {
                    if !verify_published_entry_matches_id(
                        dir_fd,
                        &rescue_c,
                        actual_id,
                        held.file.as_raw_fd(),
                    )
                    .unwrap_or(false)
                        && is_held_zero_link(&held)
                    {
                        *loc = VerifyUnlinkLocation::AlreadyDisposed;
                        let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                            dir_fd,
                            &mut held,
                            orig_mode,
                            expected_size,
                            expected_sha256,
                            None,
                            pfx,
                            name_str,
                            &iso_name,
                            false,
                            false,
                        );
                        drop(held);
                        return rescue_res;
                    }
                    published_name = rescue_name;
                    *loc = VerifyUnlinkLocation::AlreadyDisposed;
                }
                Err(pub_err) => {
                    if is_held_zero_link(&held) {
                        *loc = VerifyUnlinkLocation::AlreadyDisposed;
                        let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                            dir_fd,
                            &mut held,
                            orig_mode,
                            expected_size,
                            expected_sha256,
                            None,
                            pfx,
                            name_str,
                            &iso_name,
                            false,
                            false,
                        );
                        drop(held);
                        return rescue_res;
                    }
                    drop(held);
                    *loc = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.clone());
                    let sync_note = match fsync_dir_fd_strict(dir_fd) {
                        Ok(()) => String::new(),
                        Err(se) => format!("; AND directory fsync failed ({se})"),
                    };
                    bail!(
                        "concurrent post-verification edit preserved at {iso_name} (original inode never unlinked; rename to {rescue_name} failed: {pub_err}){sync_note}"
                    );
                }
            }
        }
        drop(held);
        fsync_dir_fd_strict(dir_fd)?;
        return Ok(VerifyUnlinkOutcome::RescuedConcurrentEdit {
            rescued_name: published_name,
            lease_broken: false,
        });
    }

    if let Some(reason) = iso_busy_reason {
        if is_held_zero_link(&held) {
            *loc = VerifyUnlinkLocation::AlreadyDisposed;
            let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                dir_fd,
                &mut held,
                orig_mode,
                expected_size,
                expected_sha256,
                restore_c,
                pfx,
                name_str,
                &iso_name,
                false,
                false,
            );
            drop(held);
            return match rescue_res {
                Ok(out @ VerifyUnlinkOutcome::RescuedConcurrentEdit { .. }) => Ok(out),
                Ok(other) => Ok(other),
                Err(re) => Err(re).context(format!(
                    "retryable contention after isolating {name_str} ({reason}) AND zero-link rescue failed (R33 P0-05)"
                )),
            };
        }
        let mode_res = held.restore_mode_strict();
        drop(held);
        let restore_res = restore_iso_to_name_checked(loc);
        let sync_res = fsync_dir_fd_strict(dir_fd);
        if mode_res.is_err() || restore_res.is_err() || sync_res.is_err() {
            let mut ctx = String::new();
            if let Err(me) = mode_res {
                ctx.push_str(&format!("; mode restore failed ({me})"));
            }
            if let Err(re) = restore_res {
                ctx.push_str(&format_restore_fail_note(loc, &re));
            }
            if let Err(se) = sync_res {
                ctx.push_str(&format!("; directory fsync failed ({se})"));
            }
            bail!("retryable contention after isolating {name_str} ({reason}) (R31 P1-A){ctx}");
        }
        return Ok(VerifyUnlinkOutcome::BusyRetryable(reason));
    }

    if let Some(cb) = hooks.post_iso_hash_hook {
        cb();
    }
    for (gate_label, gate_opt) in [
        ("retirement pre-commit gate", hooks.pre_commit_gate),
        (
            "post-isolation pre-unlink gate",
            hooks.post_iso_pre_unlink_gate,
        ),
    ] {
        let Some(gate) = gate_opt else {
            continue;
        };
        match gate() {
            Ok(true) => {}
            Ok(false) => {
                // R33 P0-05(B): Check zero-link last-copy rescue STRICTLY BEFORE dropping `held`!
                if is_held_zero_link(&held) {
                    *loc = VerifyUnlinkLocation::AlreadyDisposed;
                    let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                        dir_fd,
                        &mut held,
                        orig_mode,
                        expected_size,
                        expected_sha256,
                        restore_c,
                        pfx,
                        name_str,
                        &iso_name,
                        false,
                        false,
                    );
                    drop(held);
                    return match rescue_res {
                        Ok(out @ VerifyUnlinkOutcome::RescuedConcurrentEdit { .. }) => Ok(out),
                        Ok(_) => Ok(VerifyUnlinkOutcome::AbortedByGate),
                        Err(re) => Err(re).context(format!(
                            "{gate_label} aborted after isolating {name_str} AND zero-link rescue failed (R33 P0-05)"
                        )),
                    };
                }
                let mode_res = held.restore_mode_strict();
                drop(held);
                let restore_res = restore_iso_to_name_checked(loc);
                let sync_res = fsync_dir_fd_strict(dir_fd);
                if mode_res.is_err() || restore_res.is_err() || sync_res.is_err() {
                    let mut ctx = String::new();
                    if let Err(me) = mode_res {
                        ctx.push_str(&format!("; mode restore failed ({me})"));
                    }
                    if let Err(re) = restore_res {
                        ctx.push_str(&format_restore_fail_note(loc, &re));
                    }
                    if let Err(se) = sync_res {
                        ctx.push_str(&format!("; directory fsync failed ({se})"));
                    }
                    bail!("{gate_label} aborted after isolating {name_str} (R31 P1-A){ctx}");
                }
                return Ok(VerifyUnlinkOutcome::AbortedByGate);
            }
            Err(gate_err) => {
                // R33 P0-05(B): Rescue genuine zero-link edited bytes BEFORE releasing `held` AND
                // preserve `gate_err` + rescue location loudly!
                if is_held_zero_link(&held) {
                    *loc = VerifyUnlinkLocation::AlreadyDisposed;
                    let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                        dir_fd,
                        &mut held,
                        orig_mode,
                        expected_size,
                        expected_sha256,
                        restore_c,
                        pfx,
                        name_str,
                        &iso_name,
                        false,
                        false,
                    );
                    drop(held);
                    let rescue_note = match rescue_res {
                        Ok(VerifyUnlinkOutcome::RescuedConcurrentEdit { rescued_name, .. }) => {
                            format!(
                                "; concurrent zero-link edit rescued to {rescued_name} (R33 P0-05)"
                            )
                        }
                        Ok(_) => {
                            "; isolated original already unlinked with unchanged bytes (R33 P0-05)"
                                .to_string()
                        }
                        Err(re) => format!("; AND zero-link rescue failed ({re:#}) (R33 P0-05)"),
                    };
                    return Err(gate_err).context(format!(
                        "{gate_label} failed after isolating {name_str}{rescue_note}"
                    ));
                }
                let mode_res = held.restore_mode_strict();
                drop(held);
                let restore_res = restore_iso_to_name_checked(loc);
                let sync_res = fsync_dir_fd_strict(dir_fd);
                let mut ctx = String::new();
                if let Err(me) = mode_res {
                    ctx.push_str(&format!("; mode restore failed ({me})"));
                }
                if let Err(re) = restore_res {
                    ctx.push_str(&format_restore_fail_note(loc, &re));
                }
                if let Err(se) = sync_res {
                    ctx.push_str(&format!("; directory fsync failed ({se})"));
                }
                return if ctx.is_empty() {
                    Err(gate_err)
                } else {
                    Err(gate_err).context(format!(
                        "{gate_label} failed after isolating {name_str}{ctx}"
                    ))
                };
            }
        }
    }

    // R16 Blocker #3: Immediately AFTER the post-isolation streamed hash and IMMEDIATELY BEFORE
    // `unlinkat(iso_c)` — with ZERO intervening sleeps or I/O — run zero-sleep:
    //   1. `fstatat(dir_fd, iso_c)` confirming `iso_c` STILL holds `actual_id` (so replacing
    //      `iso_c` with independent `C` during the streamed hash NEVER unlinks `C`!);
    //   2. `fstat(held.file)` confirming `st_nlink == nlink_before` and `stat_unchanged` (so
    //      unlinking/replacing `iso_c` or adding a hard link during the hash is caught BEFORE
    //      `unlinkat`!);
    //   3. On Linux with an active `F_WRLCK` lease, zero-sleep `F_GETLEASE == F_WRLCK`!
    let mut final_iso_st: libc::stat = unsafe { std::mem::zeroed() };
    let final_iso_rc = unsafe {
        libc::fstatat(
            dir_fd,
            iso_c.as_ptr(),
            &mut final_iso_st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if final_iso_rc != 0 {
        let err = std::io::Error::last_os_error();
        let mode_res = held.restore_mode_strict();
        if err.raw_os_error() == Some(libc::ENOENT) {
            *loc = VerifyUnlinkLocation::AlreadyDisposed;
            let mut cur_fd_st: libc::stat = unsafe { std::mem::zeroed() };
            let fd_unlinked = unsafe { libc::fstat(held.file.as_raw_fd(), &mut cur_fd_st) } == 0
                && cur_fd_st.st_nlink == 0;
            if fd_unlinked {
                // R32 P0-05: Apply consistent last-link edit rescue before releasing `held`!
                let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                    dir_fd,
                    &mut held,
                    orig_mode,
                    expected_size,
                    expected_sha256,
                    restore_c,
                    pfx,
                    name_str,
                    &iso_name,
                    false,
                    false,
                );
                drop(held);
                return rescue_res;
            }
            drop(held);
            mode_res?;
            return Ok(VerifyUnlinkOutcome::MismatchBeforeUnlink);
        }
        drop(held);
        if let Err(me) = mode_res {
            return Err(err).context(format!(
                "failed final fstatat on {iso_name} before unlink AND mode restore failed ({me})"
            ));
        }
        return Err(err).context(format!("failed final fstatat on {iso_name} before unlink"));
    }
    #[allow(clippy::unnecessary_cast)]
    if (final_iso_st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || (final_iso_st.st_dev as u64, final_iso_st.st_ino as u64) != actual_id
    {
        // `iso_c` was replaced with a DIFFERENT object `C` during post-isolation hashing!
        // DO NOT call `unlinkat(iso_c)` — `C` is preserved untouched at `iso_c` (`R32` P1-03),
        // AND if our original inode is now zero-link (`nlink == 0`), apply consistent last-link
        // rescue so a late concurrent edit is NEVER discarded (`R32` P0-05)!
        *loc = VerifyUnlinkLocation::AlreadyDisposed;
        let mode_res = held.restore_mode_strict();
        let mut cur_fd_st: libc::stat = unsafe { std::mem::zeroed() };
        let fd_unlinked = unsafe { libc::fstat(held.file.as_raw_fd(), &mut cur_fd_st) } == 0
            && cur_fd_st.st_nlink == 0;
        if fd_unlinked {
            let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                dir_fd,
                &mut held,
                orig_mode,
                expected_size,
                expected_sha256,
                restore_c,
                pfx,
                name_str,
                &iso_name,
                false,
                false,
            );
            drop(held);
            return rescue_res;
        }
        drop(held);
        mode_res?;
        return Ok(VerifyUnlinkOutcome::MismatchBeforeUnlink);
    }
    let mut st_final_pre_u: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(held.file.as_raw_fd(), &mut st_final_pre_u) } != 0 {
        let err = std::io::Error::last_os_error();
        if let Err(me) = held.restore_mode_strict() {
            return Err(err).context(format!(
                "failed final fstat before unlink of {iso_name} AND mode restore failed ({me})"
            ));
        }
        return Err(err).context(format!("failed final fstat before unlink of {iso_name}"));
    }
    #[allow(clippy::unnecessary_cast)]
    let final_pre_u_ok = (st_final_pre_u.st_nlink as u64) == nlink_before
        && stat_unchanged(&st_iso, &st_final_pre_u)
        && (!applied_ro_barrier || (st_final_pre_u.st_mode & 0o7777) == 0o400);
    if !final_pre_u_ok {
        held.restore_mode_strict()?;
        #[allow(clippy::unnecessary_cast)]
        if (st_final_pre_u.st_nlink as u64) != nlink_before {
            if !already_isolated && (st_final_pre_u.st_nlink as u64) > nlink_before {
                drop(held);
                let restore_res = restore_iso_to_name_checked(loc);
                let sync_res = fsync_dir_fd_strict(dir_fd);
                if restore_res.is_err() || sync_res.is_err() {
                    let mut ctx = String::new();
                    if let Err(re) = restore_res {
                        ctx.push_str(&format_restore_fail_note(loc, &re));
                    }
                    if let Err(se) = sync_res {
                        ctx.push_str(&format!("; directory fsync failed ({se})"));
                    }
                    bail!(
                        "extra hard link appeared during post-isolation hash of {name_str} (R31 P1-A){ctx}"
                    );
                }
            } else if (st_final_pre_u.st_nlink as u64) < nlink_before {
                *loc = VerifyUnlinkLocation::AlreadyDisposed;
                if st_final_pre_u.st_nlink == 0 {
                    let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                        dir_fd,
                        &mut held,
                        orig_mode,
                        expected_size,
                        expected_sha256,
                        restore_c,
                        pfx,
                        name_str,
                        &iso_name,
                        false,
                        false,
                    );
                    drop(held);
                    return rescue_res;
                }
                drop(held);
            } else {
                drop(held);
            }
            return Ok(VerifyUnlinkOutcome::MismatchBeforeUnlink);
        }
        held.file.sync_all()?;
        if !iso_holds_actual_id().with_context(|| {
            format!("failed re-stating {iso_name} before post-hash edit restore (R32 P0-03)")
        })? {
            *loc = VerifyUnlinkLocation::AlreadyDisposed;
            let mut cur_fd_st: libc::stat = unsafe { std::mem::zeroed() };
            let fd_unlinked = unsafe { libc::fstat(held.file.as_raw_fd(), &mut cur_fd_st) } == 0
                && cur_fd_st.st_nlink == 0;
            if fd_unlinked {
                // R32 P0-05: Late edit + identity loss -> rescue from live held FD!
                let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                    dir_fd,
                    &mut held,
                    orig_mode,
                    expected_size,
                    expected_sha256,
                    restore_c,
                    pfx,
                    name_str,
                    &iso_name,
                    false,
                    false,
                );
                drop(held);
                return rescue_res;
            }
            drop(held);
            let sync_note = match fsync_dir_fd_strict(dir_fd) {
                Ok(()) => String::new(),
                Err(se) => format!("; AND directory fsync failed ({se})"),
            };
            bail!(
                "isolated sibling {iso_name} no longer holds pinned inode {actual_id:?} during post-hash edit recovery; refusing to promote unrelated occupant into destination (R32 P0-03){sync_note}"
            );
        }
        let published_name: String;
        if let Some(dest_c) = restore_c {
            match atomic_rename_noreplace_in_dir_fd(dir_fd, &iso_c, dest_c) {
                Ok(()) => {
                    if !verify_published_entry_matches_id(
                        dir_fd,
                        dest_c,
                        actual_id,
                        held.file.as_raw_fd(),
                    )
                    .unwrap_or(false)
                        && is_held_zero_link(&held)
                    {
                        *loc = VerifyUnlinkLocation::AlreadyDisposed;
                        let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                            dir_fd,
                            &mut held,
                            orig_mode,
                            expected_size,
                            expected_sha256,
                            None,
                            pfx,
                            name_str,
                            &iso_name,
                            false,
                            false,
                        );
                        drop(held);
                        return rescue_res;
                    }
                    published_name = dest_c.to_string_lossy().into_owned();
                    *loc = VerifyUnlinkLocation::AlreadyDisposed;
                }
                Err(restore_err) => {
                    if is_held_zero_link(&held) {
                        *loc = VerifyUnlinkLocation::AlreadyDisposed;
                        let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                            dir_fd,
                            &mut held,
                            orig_mode,
                            expected_size,
                            expected_sha256,
                            restore_c,
                            pfx,
                            name_str,
                            &iso_name,
                            false,
                            false,
                        );
                        drop(held);
                        return rescue_res;
                    }
                    let rescue_name = format!(".{pfx}.recovered-edit-{}", Uuid::new_v4());
                    let rescue_c = CString::new(rescue_name.as_bytes())?;
                    match atomic_rename_noreplace_in_dir_fd(dir_fd, &iso_c, &rescue_c) {
                        Ok(()) => {
                            if !verify_published_entry_matches_id(
                                dir_fd,
                                &rescue_c,
                                actual_id,
                                held.file.as_raw_fd(),
                            )
                            .unwrap_or(false)
                                && is_held_zero_link(&held)
                            {
                                *loc = VerifyUnlinkLocation::AlreadyDisposed;
                                let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                                    dir_fd,
                                    &mut held,
                                    orig_mode,
                                    expected_size,
                                    expected_sha256,
                                    None,
                                    pfx,
                                    name_str,
                                    &iso_name,
                                    false,
                                    false,
                                );
                                drop(held);
                                return rescue_res;
                            }
                            drop(held);
                            *loc = VerifyUnlinkLocation::AlreadyDisposed;
                            let sync_note = match fsync_dir_fd_strict(dir_fd) {
                                Ok(()) => String::new(),
                                Err(se) => format!("; AND directory fsync failed ({se})"),
                            };
                            bail!(
                                "concurrent post-hash edit preserved at {rescue_name} (original inode never unlinked) because restore failed ({restore_err}){sync_note}"
                            );
                        }
                        Err(pub_err) => {
                            if is_held_zero_link(&held) {
                                *loc = VerifyUnlinkLocation::AlreadyDisposed;
                                let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                                    dir_fd,
                                    &mut held,
                                    orig_mode,
                                    expected_size,
                                    expected_sha256,
                                    None,
                                    pfx,
                                    name_str,
                                    &iso_name,
                                    false,
                                    false,
                                );
                                drop(held);
                                return rescue_res;
                            }
                            drop(held);
                            *loc = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.clone());
                            let sync_note = match fsync_dir_fd_strict(dir_fd) {
                                Ok(()) => String::new(),
                                Err(se) => format!("; AND directory fsync failed ({se})"),
                            };
                            bail!(
                                "concurrent post-hash edit preserved at {iso_name} (restore failed: {restore_err}; rename to {rescue_name} failed: {pub_err}){sync_note}"
                            );
                        }
                    }
                }
            }
        } else {
            let rescue_name = format!(".{pfx}.recovered-edit-{}", Uuid::new_v4());
            let rescue_c = CString::new(rescue_name.as_bytes())?;
            match atomic_rename_noreplace_in_dir_fd(dir_fd, &iso_c, &rescue_c) {
                Ok(()) => {
                    if !verify_published_entry_matches_id(
                        dir_fd,
                        &rescue_c,
                        actual_id,
                        held.file.as_raw_fd(),
                    )
                    .unwrap_or(false)
                        && is_held_zero_link(&held)
                    {
                        *loc = VerifyUnlinkLocation::AlreadyDisposed;
                        let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                            dir_fd,
                            &mut held,
                            orig_mode,
                            expected_size,
                            expected_sha256,
                            None,
                            pfx,
                            name_str,
                            &iso_name,
                            false,
                            false,
                        );
                        drop(held);
                        return rescue_res;
                    }
                    published_name = rescue_name;
                    *loc = VerifyUnlinkLocation::AlreadyDisposed;
                }
                Err(pub_err) => {
                    if is_held_zero_link(&held) {
                        *loc = VerifyUnlinkLocation::AlreadyDisposed;
                        let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                            dir_fd,
                            &mut held,
                            orig_mode,
                            expected_size,
                            expected_sha256,
                            None,
                            pfx,
                            name_str,
                            &iso_name,
                            false,
                            false,
                        );
                        drop(held);
                        return rescue_res;
                    }
                    drop(held);
                    *loc = VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name.clone());
                    let sync_note = match fsync_dir_fd_strict(dir_fd) {
                        Ok(()) => String::new(),
                        Err(se) => format!("; AND directory fsync failed ({se})"),
                    };
                    bail!(
                        "concurrent post-hash edit preserved at {iso_name} (rename to {rescue_name} failed: {pub_err}){sync_note}"
                    );
                }
            }
        }
        drop(held);
        fsync_dir_fd_strict(dir_fd)?;
        return Ok(VerifyUnlinkOutcome::RescuedConcurrentEdit {
            rescued_name: published_name,
            lease_broken: false,
        });
    }
    #[cfg(target_os = "linux")]
    if held.has_kernel_lease()
        && !skip_open_fd_check
        && unsafe { libc::fcntl(held.file.as_raw_fd(), libc::F_GETLEASE) } != libc::F_WRLCK
    {
        // R33 P0-05(B) & P1-03: Check zero-link rescue BEFORE releasing `held`, AND use
        // `format_restore_fail_note` so `AlreadyDisposed` never falsely claims `{iso_name}`!
        if is_held_zero_link(&held) {
            *loc = VerifyUnlinkLocation::AlreadyDisposed;
            let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                dir_fd,
                &mut held,
                orig_mode,
                expected_size,
                expected_sha256,
                restore_c,
                pfx,
                name_str,
                &iso_name,
                true,
                false,
            );
            drop(held);
            return rescue_res;
        }
        let mode_res = held.restore_mode_strict();
        drop(held);
        let restore_res = restore_iso_to_name_checked(loc);
        let sync_res = fsync_dir_fd_strict(dir_fd);
        if mode_res.is_err() || restore_res.is_err() || sync_res.is_err() {
            let mut ctx = String::new();
            if let Err(me) = mode_res {
                ctx.push_str(&format!("; mode restore failed ({me})"));
            }
            if let Err(re) = restore_res {
                ctx.push_str(&format_restore_fail_note(loc, &re));
            }
            if let Err(se) = sync_res {
                ctx.push_str(&format!("; directory fsync failed ({se})"));
            }
            bail!(
                "exclusive kernel file lease broken immediately before unlink of {name_str} (R31 P1-A / R33 P1-03){ctx}"
            );
        }
        return Ok(VerifyUnlinkOutcome::BusyRetryable(
            "exclusive kernel file lease was broken immediately before unlink",
        ));
    }

    #[cfg(test)]
    if let Some(cb) = hooks.pre_unlink_raw_hook {
        cb();
    }

    // Final destructive unlink of the isolated, post-quarantine-verified sibling `iso_c`
    // WHILE STILL HOLDING `held.file` OPEN (and Linux `F_WRLCK` lease active!).
    let unlink_rc = unsafe { libc::unlinkat(dir_fd, iso_c.as_ptr(), 0) };
    if unlink_rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            *loc = VerifyUnlinkLocation::AlreadyDisposed;
            // R33 P0-05(B): If our held inode is now zero-link (concurrently edited + unlinked
            // right before `unlinkat`), rescue genuine edited bytes BEFORE dropping `held`!
            if is_held_zero_link(&held) {
                let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                    dir_fd,
                    &mut held,
                    orig_mode,
                    expected_size,
                    expected_sha256,
                    restore_c,
                    pfx,
                    name_str,
                    &iso_name,
                    false,
                    false,
                );
                drop(held);
                return rescue_res;
            }
            if let Err(mode_err) = held.restore_mode_strict() {
                return Err(err).context(format!(
                    "failed to unlink isolated sibling {iso_name} AND failed to restore original mode ({mode_err})"
                ));
            }
            return Ok(VerifyUnlinkOutcome::MismatchBeforeUnlink);
        }
        if is_held_zero_link(&held) {
            *loc = VerifyUnlinkLocation::AlreadyDisposed;
            let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
                dir_fd,
                &mut held,
                orig_mode,
                expected_size,
                expected_sha256,
                restore_c,
                pfx,
                name_str,
                &iso_name,
                false,
                false,
            );
            drop(held);
            let rescue_note = match rescue_res {
                Ok(VerifyUnlinkOutcome::RescuedConcurrentEdit { rescued_name, .. }) => {
                    format!("; AND concurrent zero-link edit rescued to {rescued_name} (R33 P0-05)")
                }
                Ok(_) => String::new(),
                Err(re) => format!("; AND zero-link rescue failed ({re:#}) (R33 P0-05)"),
            };
            return Err(err).context(format!(
                "failed to unlink verified isolated sibling {iso_name} under held-FD guard{rescue_note}"
            ));
        }
        if let Err(mode_err) = held.restore_mode_strict() {
            return Err(err).context(format!(
                "failed to unlink isolated sibling {iso_name} AND failed to restore original mode ({mode_err})"
            ));
        }
        return Err(err).context(format!(
            "failed to unlink verified isolated sibling {iso_name} under held-FD guard"
        ));
    }
    *loc = VerifyUnlinkLocation::AlreadyDisposed;

    #[cfg(test)]
    if let Some(cb) = hooks.after_unlink_before_lease_hook {
        cb();
    }

    // Post-unlink assertions:
    // 1. Confirm `st_nlink` dropped by 1 (post-condition assertion; POSIX lacks `funlinkat`).
    //    If `st_nlink` did NOT drop as expected (inode still survives via another link!), strictly
    //    restore `orig_mode` BEFORE bailing so a surviving inode can never stay frozen (`R16` #2)!
    // 2. On Linux with an active `F_WRLCK` lease, confirm `F_GETLEASE == F_WRLCK` STILL holds
    //    after `unlinkat`, proving no opener raced during `[pre-check, unlinkat]`.
    // 3. Defense-in-depth live-FD check + rescue (for privileged writers or test hooks).
    let mut st_post: libc::stat = unsafe { std::mem::zeroed() };
    let mut post_unlink_io_err: Option<anyhow::Error> =
        if unsafe { libc::fstat(held.file.as_raw_fd(), &mut st_post) } != 0 {
            Some(
                anyhow::Error::from(std::io::Error::last_os_error())
                    .context(format!("post-unlink fstat failed on {iso_name}")),
            )
        } else {
            None
        };
    if post_unlink_io_err.is_none() {
        #[allow(clippy::unnecessary_cast)]
        let nlink_post = st_post.st_nlink as u64;
        if nlink_post != nlink_before.saturating_sub(1) {
            let mode_note = match held.restore_mode_strict() {
                Ok(()) => String::new(),
                Err(me) => format!("; AND failed to restore original mode ({me})"),
            };
            bail!(
                "held-FD unlink of {name_str} did not decrement target inode link count ({nlink_before} -> {nlink_post}); concurrent directory-entry replacement or extra hard link detected{mode_note}"
            );
        }
    }
    #[cfg_attr(not(any(target_os = "linux", test)), allow(unused_mut))]
    let mut post_lease_broken = false;
    #[cfg(target_os = "linux")]
    if post_unlink_io_err.is_none()
        && ((held.has_kernel_lease() && !skip_open_fd_check) || {
            #[cfg(test)]
            {
                hooks.inject_post_unlink_lease_result_for_test.is_some()
            }
            #[cfg(not(test))]
            {
                false
            }
        })
    {
        #[cfg(test)]
        let (cur_lease, lease_errno) = match hooks.inject_post_unlink_lease_result_for_test {
            Some(sim) => (sim, Some(libc::EIO)),
            None => (
                unsafe { libc::fcntl(held.file.as_raw_fd(), libc::F_GETLEASE) },
                None,
            ),
        };
        #[cfg(not(test))]
        let (cur_lease, lease_errno): (libc::c_int, Option<i32>) = (
            unsafe { libc::fcntl(held.file.as_raw_fd(), libc::F_GETLEASE) },
            None,
        );
        match classify_post_unlink_lease_result(cur_lease, libc::F_WRLCK) {
            PostUnlinkLeaseStatus::SyscallError => {
                let err = lease_errno
                    .map(std::io::Error::from_raw_os_error)
                    .unwrap_or_else(std::io::Error::last_os_error);
                post_unlink_io_err = Some(
                    anyhow::Error::from(err)
                        .context(format!("post-unlink F_GETLEASE check failed on {iso_name}")),
                );
            }
            PostUnlinkLeaseStatus::Broken => {
                // R24 §5.3: Record nonnegative loss of the exclusive write lease! Still verify
                // bytes below so modified bytes enter `.recovered-edit-*` rescue, while unchanged
                // bytes refuse silent retirement (`Err`)!
                post_lease_broken = true;
            }
            PostUnlinkLeaseStatus::Active => {}
        }
    }
    #[cfg(all(test, not(target_os = "linux")))]
    if post_unlink_io_err.is_none()
        && let Some(sim_lease) = hooks.inject_post_unlink_lease_result_for_test
    {
        #[allow(clippy::unnecessary_cast)]
        match classify_post_unlink_lease_result(sim_lease, libc::F_WRLCK as i32) {
            PostUnlinkLeaseStatus::SyscallError => {
                post_unlink_io_err = Some(
                    anyhow::Error::from(std::io::Error::from_raw_os_error(libc::EIO))
                        .context(format!("post-unlink F_GETLEASE check failed on {iso_name}")),
                );
            }
            PostUnlinkLeaseStatus::Broken => {
                post_lease_broken = true;
            }
            PostUnlinkLeaseStatus::Active => {}
        }
    }
    // R23 §3.3: ALWAYS verify the actual descriptor bytes after unlink (unless an OS I/O error
    // already occurred) so `.recovered-edit-*` rescue is ONLY ever triggered by a verified byte
    // change — never solely by a lease-check syscall error or metadata-only touch!
    let post_content_matches = if post_unlink_io_err.is_none() {
        #[cfg(test)]
        let injected_read_err = if hooks.inject_post_unlink_io_err_for_test {
            Some(anyhow!("injected post-unlink read EIO on {iso_name}"))
        } else {
            None
        };
        #[cfg(not(test))]
        let injected_read_err: Option<anyhow::Error> = None;
        if let Some(e) = injected_read_err {
            post_unlink_io_err = Some(e);
            false
        } else {
            match held.file.seek(SeekFrom::Start(0)) {
                Ok(_) => match stream_hash(&mut held.file, None) {
                    Ok((sha3, total3)) => {
                        total3 == expected_size && sha3.eq_ignore_ascii_case(expected_sha256)
                    }
                    Err(e) => {
                        post_unlink_io_err = Some(
                            e.context(format!("post-unlink streamed hash failed on {iso_name}")),
                        );
                        false
                    }
                },
                Err(e) => {
                    post_unlink_io_err = Some(
                        anyhow::Error::from(e)
                            .context(format!("post-unlink seek failed on {iso_name}")),
                    );
                    false
                }
            }
        }
    } else {
        false
    };

    // R22 §2.3 / R31 P1-A / R32 P1-03: Propagate post-unlink descriptor I/O errors directly as `Err`
    // (preserving BOTH any already-detected lease break AND any directory fsync error!) instead of
    // fabricating a `.recovered-edit-*` sibling!
    if let Some(io_err) = post_unlink_io_err {
        held.disarm_mode_restore();
        drop(held);
        let lease_note = if post_lease_broken {
            "; AND exclusive kernel write lease was broken"
        } else {
            ""
        };
        let sync_note = match fsync_dir_fd_strict(dir_fd) {
            Ok(()) => String::new(),
            Err(se) => format!("; AND directory fsync failed ({se})"),
        };
        return Err(io_err).context(format!(
            "post-unlink I/O error verifying removed {name_str} (refusing spurious .recovered-edit-* publication; R22 §2.3 / R31 P1-A / R32 P1-03){lease_note}{sync_note}"
        ));
    }

    if !post_content_matches {
        // R32 P0-05 & P1-03: Delegate to unified pinned-temp rescue helper (keeps `rf` and `held`
        // open across publication AND aggregates `post_lease_broken` + `fsync_dir_fd_strict`)!
        let rescue_res = rescue_held_fd_if_changed_in_dir_fd(
            dir_fd,
            &mut held,
            orig_mode,
            expected_size,
            expected_sha256,
            restore_c,
            pfx,
            name_str,
            &iso_name,
            post_lease_broken,
            true,
        );
        drop(held);
        return rescue_res;
    }

    held.disarm_mode_restore();
    drop(held);
    let sync_res = fsync_dir_fd_strict(dir_fd);
    if post_lease_broken {
        let sync_note = match sync_res {
            Ok(()) => String::new(),
            Err(se) => format!("; AND directory fsync failed ({se})"),
        };
        bail!(
            "exclusive kernel write lease on {name_str} was broken before unlink completed (bytes unchanged; refusing unverified lease retirement; R24 §5.3 / R32 P1-03){sync_note}"
        );
    }
    sync_res?;
    Ok(VerifyUnlinkOutcome::Unlinked)
}

/// Extended staging hard-link alias cleanup that ALSO persists durable disposition via
/// `before_unlink` strictly AFTER verifying `expected_dev_ino` + `expected_sha256` on a held FD
/// and strictly BEFORE isolating/unlinking `staging_path`, then restores a frozen `0400` mode on
/// `dest_path` (`R10-01`, `R22`/`R23` §2.7, `R29` P0-A)!
pub(crate) fn unlink_staging_hardlink_if_owned_with_mode_and_disposition<F>(
    staging_path: &Path,
    dest_path: Option<&Path>,
    expected_dev_ino: (u64, u64),
    expected_sha256: &str,
    restore_mode: Option<u32>,
    mut before_unlink: F,
) -> Result<bool>
where
    F: FnMut() -> Result<()>,
{
    let fname = staging_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid staging filename {}", staging_path.display()))?;
    if !fname.starts_with('.') || (!fname.contains(".tmp-") && !fname.contains(".swap-")) {
        bail!(
            "refusing non-staging path {} in staging hard-link cleanup",
            staging_path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::AsRawFd;
        let parent = staging_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let restore_hints: Vec<((u64, u64), &str, u32)> = restore_mode
            .map(|m| vec![(expected_dev_ino, expected_sha256, m)])
            .unwrap_or_default();
        recover_interrupted_iso_sibling_if_owned(staging_path, expected_dev_ino, &restore_hints)?;
        let dir_fd = match open_dir_fd_contained(parent, None, false) {
            Ok(fd) => fd,
            Err(e) if is_anyhow_enoent(&e) => return Ok(false),
            Err(e) => return Err(e),
        };
        let stage_c = CString::new(fname.as_bytes())?;
        let pfx = short_sibling_prefix(fname);
        let gate_logged = std::cell::Cell::new(false);
        let gate_cb = std::cell::RefCell::new(&mut before_unlink);
        let pre_unlink_gate = || -> Result<bool> {
            if !gate_logged.get() {
                (gate_cb.borrow_mut())()?;
                gate_logged.set(true);
            }
            Ok(true)
        };
        match verify_and_unlink_regular_held_fd_inner(
            dir_fd.as_raw_fd(),
            &stage_c,
            None,
            pfx,
            Some(expected_dev_ino),
            None,
            expected_sha256,
            MAX_DRY_MASTER_BYTES,
            2,
            VerifyUnlinkHooks {
                pre_commit_gate: Some(&pre_unlink_gate),
                ..Default::default()
            },
        )? {
            VerifyUnlinkOutcome::Unlinked => {
                if let (Some(dp), Some(orig_m)) = (dest_path, restore_mode)
                    && (orig_m & 0o7777) != 0o400
                    && dp
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."))
                        == parent
                    && let Some(dname) = dp.file_name().and_then(|n| n.to_str())
                {
                    let dest_c = CString::new(dname.as_bytes())?;
                    let _ = restore_frozen_single_link_mode_if_verified_in_dir_fd(
                        dir_fd.as_raw_fd(),
                        &dest_c,
                        &[(expected_dev_ino, expected_sha256, orig_m)],
                    )?;
                }
                Ok(true)
            }
            VerifyUnlinkOutcome::AlreadyAbsent
            | VerifyUnlinkOutcome::DifferentInode
            | VerifyUnlinkOutcome::MismatchBeforeUnlink
            | VerifyUnlinkOutcome::AbortedByGate => Ok(false),
            VerifyUnlinkOutcome::BusyRetryable(reason) => {
                bail!(
                    "retryable contention during staging hard-link cleanup of {}: {reason}",
                    staging_path.display()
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
                    "concurrent open-FD edit detected on staging hard-link {}; rescued to {rescued_name}{lease_note} (R33 P1-03)",
                    staging_path.display()
                );
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (dest_path, expected_dev_ino, restore_mode);
        let meta = match fs::symlink_metadata(staging_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
            Ok(m) => m,
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Ok(false);
        }
        let (pre_sha, _, pre_meta) = stat_and_hash_regular_file_stable_with_meta_no_follow(
            staging_path,
            MAX_DRY_MASTER_BYTES,
        )?;
        let Some(verified_meta) = pre_meta.filter(|(_, mt)| mt.is_some()) else {
            return Ok(false);
        };
        if !pre_sha.eq_ignore_ascii_case(expected_sha256) {
            return Ok(false);
        }
        before_unlink()?;
        // R30 P0-03: Revalidate actual staging content AND metadata AFTER disposition callback
        // and immediately before removing `staging_path`!
        let (post_sha, _, post_meta) = stat_and_hash_regular_file_stable_with_meta_no_follow(
            staging_path,
            MAX_DRY_MASTER_BYTES,
        )?;
        if !post_sha.eq_ignore_ascii_case(expected_sha256) || post_meta != Some(verified_meta) {
            return Ok(false);
        }
        let cur_md = fs::symlink_metadata(staging_path)?;
        if cur_md.file_type().is_symlink()
            || !cur_md.is_file()
            || (cur_md.len(), cur_md.modified().ok()) != verified_meta
        {
            return Ok(false);
        }
        unlink_in_dir_fd(staging_path)
    }
}

/// Extended staging hard-link alias cleanup for non-swap `.tmp-*` siblings (or Unix tests) that
/// have no swap-disposition record.
pub(crate) fn unlink_staging_hardlink_if_owned_with_mode(
    staging_path: &Path,
    dest_path: Option<&Path>,
    expected_dev_ino: (u64, u64),
    expected_sha256: &str,
    restore_mode: Option<u32>,
) -> Result<bool> {
    unlink_staging_hardlink_if_owned_with_mode_and_disposition(
        staging_path,
        dest_path,
        expected_dev_ino,
        expected_sha256,
        restore_mode,
        || Ok(()),
    )
}

/// Reconcile a leftover private hard-link alias (`.tmp-*`, `.swap-*`, `.quarantine-*`, or
/// `.rm-*`) ONLY AFTER positively proving `dest_path` ALREADY exists in the same directory with
/// the exact same `(st_dev, st_ino) == expected_dev_ino`, invoking `before_unlink` strictly
/// inside `pre_commit_gate` (immediately before isolating/unlinking `alias_path`) and re-verifying
/// `dest_path` still holds `expected_dev_ino` (`R12` Blocker #4, `R14`/`R18` #2, `R29` P0-A).
pub(crate) fn unlink_restored_hardlink_alias_if_same_as_dest_with_disposition<F>(
    alias_path: &Path,
    dest_path: &Path,
    expected_dev_ino: (u64, u64),
    expected_sha256: &str,
    restore_mode: Option<u32>,
    mut before_unlink: F,
) -> Result<bool>
where
    F: FnMut() -> Result<()>,
{
    let fname = alias_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid alias filename {}", alias_path.display()))?;
    if !fname.starts_with('.')
        || !(fname.contains(".tmp-")
            || fname.contains(".swap-")
            || fname.contains(".quarantine-")
            || fname.contains(".rm-"))
    {
        bail!(
            "refusing non-private path {} in restored hard-link alias cleanup",
            alias_path.display()
        );
    }
    let dname = dest_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid dest filename {}", dest_path.display()))?;
    let parent = alias_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let dest_parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent != dest_parent {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::AsRawFd;
        let restore_hints: Vec<((u64, u64), &str, u32)> = restore_mode
            .map(|m| vec![(expected_dev_ino, expected_sha256, m)])
            .unwrap_or_default();
        let dir_fd = match open_dir_fd_contained(parent, None, false) {
            Ok(fd) => fd,
            Err(e) if is_anyhow_enoent(&e) => return Ok(false),
            Err(e) => return Err(e),
        };
        let dest_c = CString::new(dname.as_bytes())?;
        let mut dest_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                dest_c.as_ptr(),
                &mut dest_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(false);
            }
            return Err(err).with_context(|| {
                format!(
                    "failed to stat destination {} during hard-link alias check",
                    dest_path.display()
                )
            });
        }
        if (dest_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Ok(false);
        }
        #[allow(clippy::unnecessary_cast)]
        if (dest_st.st_dev as u64, dest_st.st_ino as u64) != expected_dev_ino {
            return Ok(false);
        }
        // R32 P1-01 / R33 P1-01: First drop any exact 3-link interrupted `.iso2`/`.iso` fallback
        // companion (`(dest_c, base_q_c, comp_c)` sharing `expected_dev_ino` with `st_nlink == 3`
        // -> `2`) BEFORE single/two-link `.iso` recovery and the strict 2-link alias check!
        let mut effective_fname: &str = fname;
        #[allow(clippy::unnecessary_cast)]
        if (dest_st.st_nlink as u64) == 3 && fname.starts_with('.') && fname.contains(".rm-") {
            let base_q_fname = fname
                .strip_suffix(".iso2")
                .or_else(|| fname.strip_suffix(".iso"))
                .unwrap_or(fname);
            let base_q_c = CString::new(base_q_fname.as_bytes())?;
            for suffix in [".iso2", ".iso"] {
                let comp_name = format!("{base_q_fname}{suffix}");
                let comp_c = CString::new(comp_name.as_bytes())?;
                let comp_path = parent.join(&comp_name);
                if drop_interrupted_three_link_iso_companion_if_exact(
                    dir_fd.as_raw_fd(),
                    &dest_c,
                    &base_q_c,
                    &comp_c,
                    &comp_path,
                    expected_dev_ino,
                )? {
                    if comp_name == fname {
                        effective_fname = base_q_fname;
                    }
                    // Refresh `dest_st` (`st_nlink` is now 2)!
                    if unsafe {
                        libc::fstatat(
                            dir_fd.as_raw_fd(),
                            dest_c.as_ptr(),
                            &mut dest_st,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    } != 0
                    {
                        return Ok(false);
                    }
                    break;
                }
            }
        }

        // R32 P1-01: Ownership-first `.iso` reconciliation STRICTLY AFTER verifying `dest_c`
        // holds `expected_dev_ino` — NEVER renames an unowned `.iso` into `.rm-*` and NEVER
        // unlinks an unrelated shared-inode pair!
        recover_interrupted_iso_sibling_if_owned(
            &parent.join(effective_fname),
            expected_dev_ino,
            &restore_hints,
        )?;

        // R15/R18 Blocker #2: NEVER modify `dest_c`'s permissions until `alias_c` has been verified
        // AND unlinked, leaving `dest_c` strictly single-link (`st_nlink == 1`) with matching
        // `(dev, ino)`, `0400` mode, and 2-pass SHA-256 on one held FD!
        // R32 P1-01: For `.rm-*` dual occupancy where `.rm-*` holds foreign `X` while `.rm-*.iso`
        // or `.rm-*.iso2` holds our owned `expected_dev_ino`, target the owned isolation entry directly!
        let mut alias_c = CString::new(effective_fname.as_bytes())?;
        let mut alias_st: libc::stat = unsafe { std::mem::zeroed() };
        let alias_has_expected = unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                alias_c.as_ptr(),
                &mut alias_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
            && (alias_st.st_mode & libc::S_IFMT) == libc::S_IFREG
            && {
                #[allow(clippy::unnecessary_cast)]
                let id = (alias_st.st_dev as u64, alias_st.st_ino as u64);
                id == expected_dev_ino
            };
        if !alias_has_expected && fname.starts_with('.') && fname.contains(".rm-") {
            let mut found_iso = false;
            for suffix in [".iso2", ".iso"] {
                let cand = format!("{fname}{suffix}");
                let cand_c = CString::new(cand.as_bytes())?;
                let mut cst: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(
                        dir_fd.as_raw_fd(),
                        cand_c.as_ptr(),
                        &mut cst,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } == 0
                    && (cst.st_mode & libc::S_IFMT) == libc::S_IFREG
                    && {
                        #[allow(clippy::unnecessary_cast)]
                        let id = (cst.st_dev as u64, cst.st_ino as u64);
                        id == expected_dev_ino
                    }
                {
                    alias_c = cand_c;
                    found_iso = true;
                    break;
                }
            }
            if !found_iso {
                return Ok(false);
            }
        }
        let mut alias_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                alias_c.as_ptr(),
                &mut alias_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(false);
            }
            return Err(err).with_context(|| {
                format!(
                    "failed to stat alias {} during hard-link alias check",
                    alias_path.display()
                )
            });
        }
        #[allow(clippy::unnecessary_cast)]
        let alias_shares_two_links = (alias_st.st_mode & libc::S_IFMT) == libc::S_IFREG
            && (alias_st.st_dev as u64, alias_st.st_ino as u64) == expected_dev_ino
            && (alias_st.st_nlink as u64) == 2
            && (dest_st.st_nlink as u64) == 2;
        if !alias_shares_two_links {
            return Ok(false);
        }
        if verify_dir_entry_matches_dev_ino_and_sha_inner(
            dir_fd.as_raw_fd(),
            &alias_c,
            Some(expected_dev_ino),
            Some(expected_sha256),
            MAX_DRY_MASTER_BYTES,
            false,
            true,
            None,
        )? != DirEntryOwnership::Matches
        {
            return Ok(false);
        }

        let pfx = short_sibling_prefix(fname);
        let gate_logged = std::cell::Cell::new(false);
        let gate_cb = std::cell::RefCell::new(&mut before_unlink);
        let pre_unlink_gate = || -> Result<bool> {
            let mut cur_d: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    dest_c.as_ptr(),
                    &mut cur_d,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                return Ok(false);
            }
            #[allow(clippy::unnecessary_cast)]
            if (cur_d.st_mode & libc::S_IFMT) != libc::S_IFREG
                || (cur_d.st_dev as u64, cur_d.st_ino as u64) != expected_dev_ino
                || (cur_d.st_nlink as u64) < 2
            {
                return Ok(false);
            }
            if !gate_logged.get() {
                (gate_cb.borrow_mut())()?;
                gate_logged.set(true);
                // Revalidate `dest_c` still holds the same `(dev, ino)` with `nlink >= 2` after
                // the durable disposition callback (`R29` P0-A)!
                let mut post_d: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(
                        dir_fd.as_raw_fd(),
                        dest_c.as_ptr(),
                        &mut post_d,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } != 0
                {
                    return Ok(false);
                }
                #[allow(clippy::unnecessary_cast)]
                if (post_d.st_mode & libc::S_IFMT) != libc::S_IFREG
                    || (post_d.st_dev as u64, post_d.st_ino as u64) != expected_dev_ino
                    || (post_d.st_nlink as u64) < 2
                {
                    return Ok(false);
                }
            }
            Ok(true)
        };
        match verify_and_unlink_regular_held_fd_inner(
            dir_fd.as_raw_fd(),
            &alias_c,
            None,
            pfx,
            Some(expected_dev_ino),
            None,
            expected_sha256,
            MAX_DRY_MASTER_BYTES,
            2,
            VerifyUnlinkHooks {
                pre_commit_gate: Some(&pre_unlink_gate),
                min_links: Some(2),
                ..Default::default()
            },
        )? {
            VerifyUnlinkOutcome::Unlinked => {
                if !restore_hints.is_empty() {
                    restore_frozen_single_link_mode_if_verified_in_dir_fd(
                        dir_fd.as_raw_fd(),
                        &dest_c,
                        &restore_hints,
                    )?;
                }
                Ok(true)
            }
            VerifyUnlinkOutcome::AlreadyAbsent
            | VerifyUnlinkOutcome::DifferentInode
            | VerifyUnlinkOutcome::MismatchBeforeUnlink
            | VerifyUnlinkOutcome::AbortedByGate => Ok(false),
            VerifyUnlinkOutcome::BusyRetryable(reason) => {
                bail!(
                    "retryable contention during restored hard-link alias cleanup of {}: {reason}",
                    alias_path.display()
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
                    "concurrent open-FD edit detected on restored hard-link alias {}; rescued to {rescued_name}{lease_note} (R33 P1-03)",
                    alias_path.display()
                );
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (dname, expected_dev_ino, restore_mode);
        let (Ok(am), Ok(dm)) = (
            fs::symlink_metadata(alias_path),
            fs::symlink_metadata(dest_path),
        ) else {
            return Ok(false);
        };
        if am.file_type().is_symlink()
            || !am.is_file()
            || dm.file_type().is_symlink()
            || !dm.is_file()
        {
            return Ok(false);
        }
        let (dest_sha, _, dest_meta) =
            stat_and_hash_regular_file_stable_with_meta_no_follow(dest_path, MAX_DRY_MASTER_BYTES)?;
        let (alias_sha, _, alias_meta) = stat_and_hash_regular_file_stable_with_meta_no_follow(
            alias_path,
            MAX_DRY_MASTER_BYTES,
        )?;
        let Some(verified_meta) = dest_meta.filter(|(_, mt)| mt.is_some()) else {
            return Ok(false);
        };
        if !dest_sha.eq_ignore_ascii_case(expected_sha256)
            || !alias_sha.eq_ignore_ascii_case(expected_sha256)
            || alias_meta != Some(verified_meta)
        {
            return Ok(false);
        }
        before_unlink()?;
        // R30 P0-03 / P1-01: Revalidate BOTH `dest_path` and `alias_path` content + metadata
        // after disposition callback, ending with O(1) confirmation of `dest_path`!
        verify_conflict_pair_content_and_metadata_for_retire(
            alias_path,
            dest_path,
            expected_sha256,
            verified_meta,
        )?;
        fs::remove_file(alias_path)?;
        fsync_dir_strict(parent)?;
        Ok(true)
    }
}

#[cfg(all(test, unix))]
pub(crate) fn unlink_restored_hardlink_alias_if_same_as_dest(
    alias_path: &Path,
    dest_path: &Path,
    expected_dev_ino: (u64, u64),
    expected_sha256: &str,
    restore_mode: Option<u32>,
) -> Result<bool> {
    unlink_restored_hardlink_alias_if_same_as_dest_with_disposition(
        alias_path,
        dest_path,
        expected_dev_ino,
        expected_sha256,
        restore_mode,
        || Ok(()),
    )
}

/// If a private Constant sibling (`alias_path`) and `dest_path` in the same directory ALREADY
/// reference the exact same regular inode with `st_nlink == 2`, drop the redundant private
/// `alias_path` cleanly AFTER invoking `before_unlink` (persisting durable disposition!) and
/// re-verifying bracketed `(st_dev, st_ino, st_nlink == 2)` (`R14` Blocker #5, `R29` P0-A)!
pub(crate) fn unlink_same_inode_private_alias_if_nlink2_with_disposition<F>(
    alias_path: &Path,
    dest_path: &Path,
    expected_dev_ino: Option<(u64, u64)>,
    #[cfg_attr(not(unix), allow(unused_mut))] mut before_unlink: F,
) -> Result<bool>
where
    F: FnMut() -> Result<()>,
{
    let fname = alias_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid alias filename {}", alias_path.display()))?;
    if !fname.starts_with('.')
        || !(fname.contains(".tmp-")
            || fname.contains(".swap-")
            || fname.contains(".quarantine-")
            || fname.contains(".rm-"))
    {
        bail!(
            "refusing non-private path {} in same-inode hard-link alias cleanup",
            alias_path.display()
        );
    }
    let dname = dest_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid dest filename {}", dest_path.display()))?;
    let parent = alias_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let dest_parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent != dest_parent {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::AsRawFd;
        let dir_fd = match open_dir_fd_contained(parent, None, false) {
            Ok(fd) => fd,
            Err(e) if is_anyhow_enoent(&e) => return Ok(false),
            Err(e) => return Err(e),
        };
        let dest_c = CString::new(dname.as_bytes())?;
        let mut d_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                dest_c.as_ptr(),
                &mut d_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(false);
            }
            return Err(err).with_context(|| {
                format!(
                    "failed to stat destination {} during same-inode alias check",
                    dest_path.display()
                )
            });
        }
        #[allow(clippy::unnecessary_cast)]
        let dest_id = (d_st.st_dev as u64, d_st.st_ino as u64);
        if let Some(exp_id) = expected_dev_ino
            && dest_id != exp_id
        {
            return Ok(false);
        }
        recover_interrupted_iso_sibling_if_owned(
            alias_path,
            expected_dev_ino.unwrap_or(dest_id),
            &[],
        )?;
        let alias_c = CString::new(fname.as_bytes())?;
        let Some(matched_id) = bracketed_same_inode_nlink_check_strict(
            dir_fd.as_raw_fd(),
            &alias_c,
            &dest_c,
            true,
            expected_dev_ino,
            Some(2),
            2,
        )?
        else {
            return Ok(false);
        };
        // R29 P0-A: Persist durable disposition STRICTLY BEFORE unlinking the shared-inode alias,
        // then re-verify the EXACT same `(dev, ino, st_nlink == 2)` pair after the durable I/O!
        before_unlink()?;
        if bracketed_same_inode_nlink_check_strict(
            dir_fd.as_raw_fd(),
            &alias_c,
            &dest_c,
            true,
            Some(matched_id),
            Some(2),
            2,
        )?
        .is_none()
        {
            bail!(
                "private alias {} drifted during disposition callback before same-inode unlink for {}; preserving both (R29 P0-A)",
                alias_path.display(),
                dest_path.display()
            );
        }
        unlinkat_checked(
            dir_fd.as_raw_fd(),
            &alias_c,
            &format!(
                "redundant same-inode private hard-link alias {}",
                alias_path.display()
            ),
        )?;
        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
        Ok(true)
    }
    #[cfg(not(unix))]
    {
        let _ = (
            alias_path,
            dest_path,
            dname,
            expected_dev_ino,
            before_unlink,
        );
        Ok(false)
    }
}

#[cfg(all(test, unix))]
pub(crate) fn unlink_same_inode_private_alias_if_nlink2(
    alias_path: &Path,
    dest_path: &Path,
) -> Result<bool> {
    unlink_same_inode_private_alias_if_nlink2_with_disposition(alias_path, dest_path, None, || {
        Ok(())
    })
}

/// Conditional removal via quarantine-rename + verify-actual-detached-object + unlink (`P0-08` & `R8-P0-02`):
/// 1. Pre-checks `fstatat` (+ content SHA-256 when `expected_sha256` is supplied).
/// 2. Atomically detaches `leaf` to a private `.{fname}.rm-{uuid}` sibling inside the SAME `dir_fd`.
/// 3. Verifies BOTH `(st_dev, st_ino)` AND (for regular files) content SHA-256 + `st_nlink == 1` +
///    pre/post-read `fstat` stability on the ACTUAL detached object before unlinking!
/// 4. On ANY inode OR in-place content mismatch, restores `quarantine -> leaf` via NON-REPLACING
///    `RENAME_EXCL` / `RENAME_NOREPLACE` / `linkat` (preserving `quarantine` and failing loudly
///    if restore collides so independent modifications are NEVER destroyed!).
pub fn unlink_in_dir_fd_if_dev_ino(path: &Path, expected_dev_ino: (u64, u64)) -> Result<bool> {
    unlink_in_dir_fd_if_dev_ino_and_sha_bounded_with_wal(
        path,
        expected_dev_ino,
        None,
        MAX_DRY_MASTER_BYTES,
        |_| Ok(()),
    )
}

/// Ownership-verified quarantine-rename removal with a write-ahead callback invoked BEFORE
/// `renameat(leaf -> .leaf.rm-<uuid>)` so even a crash mid-unlink is restartable (`P0-08` & `R7-P0-01`).
pub fn unlink_in_dir_fd_if_dev_ino_with_wal<F>(
    path: &Path,
    expected_dev_ino: (u64, u64),
    before_quarantine_wal: F,
) -> Result<bool>
where
    F: FnOnce(&Path) -> Result<()>,
{
    unlink_in_dir_fd_if_dev_ino_and_sha_bounded_with_wal(
        path,
        expected_dev_ino,
        None,
        MAX_DRY_MASTER_BYTES,
        before_quarantine_wal,
    )
}

/// Safely drop an interrupted 3-link isolation fallback companion (`target_c`, `q_c`, `comp_c`)
/// ONLY when ALL THREE distinct directory entries in `dir_fd` are positively bracketed to share
/// `owned_id` with exact `st_nlink == 3` (`R33` P1-01). Because 3 distinct names inside `dir_fd`
/// account for all 3 links on the inode, NO arbitrary 3rd-party hard link can exist! Returns
/// `Ok(true)` after dropping `comp_c` (`st_nlink: 3 -> 2`) and fsyncing `dir_fd`; returns
/// `Ok(false)` without mutating anything if the exact 3-name arrangement does not hold!
#[cfg(unix)]
fn drop_interrupted_three_link_iso_companion_if_exact(
    dir_fd: libc::c_int,
    target_c: &std::ffi::CString,
    q_c: &std::ffi::CString,
    comp_c: &std::ffi::CString,
    comp_display: &Path,
    owned_id: (u64, u64),
) -> Result<bool> {
    use std::os::unix::io::{AsRawFd, FromRawFd};

    if target_c == q_c || q_c == comp_c || target_c == comp_c {
        return Ok(false);
    }
    let stat_matches_3 = |c: &std::ffi::CString| -> Result<bool> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(dir_fd, c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOENT) {
                return Ok(false);
            }
            return Err(e).context("failed fstatat during 3-link isolation companion check");
        }
        #[allow(clippy::unnecessary_cast)]
        Ok((st.st_mode & libc::S_IFMT) == libc::S_IFREG
            && (st.st_dev as u64, st.st_ino as u64) == owned_id
            && (st.st_nlink as u64) == 3)
    };
    if !stat_matches_3(target_c)? || !stat_matches_3(q_c)? || !stat_matches_3(comp_c)? {
        return Ok(false);
    }
    let raw_fd = unsafe {
        libc::openat(
            dir_fd,
            comp_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if raw_fd < 0 {
        let e = std::io::Error::last_os_error();
        if matches!(
            e.raw_os_error(),
            Some(libc::ENOENT) | Some(libc::ELOOP) | Some(libc::ENOTDIR)
        ) {
            return Ok(false);
        }
        return Err(e).with_context(|| {
            format!(
                "failed opening 3-link isolation companion {}",
                comp_display.display()
            )
        });
    }
    let f = unsafe { File::from_raw_fd(raw_fd) };
    let mut fd_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(f.as_raw_fd(), &mut fd_st) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed fstat on held 3-link isolation companion");
    }
    #[allow(clippy::unnecessary_cast)]
    if (fd_st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || (fd_st.st_dev as u64, fd_st.st_ino as u64) != owned_id
        || (fd_st.st_nlink as u64) != 3
    {
        return Ok(false);
    }
    if !stat_matches_3(target_c)? || !stat_matches_3(q_c)? || !stat_matches_3(comp_c)? {
        return Ok(false);
    }
    let mut fd_st2: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(f.as_raw_fd(), &mut fd_st2) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed bracketed fstat on held 3-link isolation companion");
    }
    #[allow(clippy::unnecessary_cast)]
    if (fd_st2.st_nlink as u64) != 3 {
        return Ok(false);
    }
    unlinkat_checked(
        dir_fd,
        comp_c,
        &format!(
            "interrupted 3-link owned quarantine isolation companion {}",
            comp_display.display()
        ),
    )?;
    let mut fd_post: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(f.as_raw_fd(), &mut fd_post) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed post-unlink fstat on 3-link isolation companion");
    }
    #[allow(clippy::unnecessary_cast)]
    if (fd_post.st_nlink as u64) != 2 {
        bail!(
            "unlinking 3-link isolation companion {} did not drop link count 3 -> 2 (got {}; R33 P1-01)",
            comp_display.display(),
            fd_post.st_nlink
        );
    }
    drop(f);
    fsync_dir_fd_strict(dir_fd)?;
    Ok(true)
}

/// Durable lifecycle state for a `.rm-*` / `.rm-swapback-*` quarantine unlink WAL record
/// (`R32` P0-01 / P1-02 / P1-04, `R33` P0-04 / P0-06).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineDetachState {
    /// Non-replacing `rename(target -> quarantine_path)` failed strictly BEFORE mutating the
    /// directory (never emitted on post-`linkat` partial fallback failures!).
    Failed,
    /// Legacy Round-31 `detach_confirmed: false` / `detached: false` record (`R33` P0-06):
    /// Round 31 could emit `detached: false` after a partial `linkat`-only fallback failure
    /// leaving a surviving 2-link alias pair! Recovery reconciles ONLY a positively verified
    /// surviving hard-link alias sharing `expected_dev_ino` with `target` (never promoting or
    /// wedging on unrelated occupants).
    LegacyDetachFailed,
    /// Non-replacing `rename(target -> quarantine_path)` succeeded AND pinned `detached_dev_ino`.
    Detached,
    /// Verified unchanged object entered final `unlinkat` (`R33` P0-04): prevents a subsequent
    /// post-unlink inode reuse after failed `Disposed` persistence from ever promoting an
    /// unrelated reused-inode occupant into a vacant live target!
    Unlinking,
    /// Legacy Round-31 `detach_confirmed: true` / `detached: true` record decoded without a
    /// pinned `detached_dev_ino` (`R32` P1-04): conservatively reconciles ONLY `expected_dev_ino`
    /// or retires when absent, NEVER promotes an unpinned unknown occupant, and fails closed
    /// preserving the WAL if an unknown occupant remains!
    LegacyDetachedUnpinned,
    /// The pinned detached object was verified-unlinked, restored to target, or preserved at its
    /// final conflict name (terminal disposition of this quarantine path).
    Disposed,
}

/// Deterministic secondary isolation sibling (`{path}.iso2`) used ONLY when isolating a verified
/// `.rm-*` file whose primary `.rm-*.iso` companion is already occupied by an unrelated inode
/// (`R32` P1-01).
pub(crate) fn iso2_sibling_path_for(path: &Path) -> Option<PathBuf> {
    let fname = path.file_name()?.to_str()?;
    if fname.ends_with(".iso") || fname.ends_with(".iso2") {
        return Some(path.to_path_buf());
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Some(parent.join(format!("{fname}.iso2")))
}

/// Lexically normalize a quarantine/target path (`R32` P1-02) so filesystem-equivalent spellings
/// such as `/dir/.f.rm-1` and `/dir/./.f.rm-1` or `/dir///.f.rm-1` map to ONE canonical key,
/// rejecting any `..` parent-directory traversal component!
pub(crate) fn normalize_quarantine_key_path(path: &Path) -> Result<String> {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                bail!(
                    "invalid quarantine record path {} contains parent-dir traversal `..` (R32 P1-02)",
                    path.display()
                );
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        bail!(
            "invalid empty quarantine record path {} (R32 P1-02)",
            path.display()
        );
    }
    Ok(out.to_string_lossy().into_owned())
}

/// Validate a same-parent quarantine path relationship (`R32` P1-02):
/// - Rejects `..` traversal components and normalizes `.` / duplicate separators,
/// - `quarantine_path` MUST live in the exact same normalized parent directory as `target_path`,
/// - MUST differ from `target_path`,
/// - MUST carry a private `.rm-` leaf name AND MUST NOT end with `.iso` or `.iso2` (reserving
///   companion isolation names against cross-intent overlap!).
pub(crate) fn validate_quarantine_same_parent(
    target_path: &Path,
    quarantine_path: &Path,
) -> Result<()> {
    let norm_t_str = normalize_quarantine_key_path(target_path)?;
    let norm_q_str = normalize_quarantine_key_path(quarantine_path)?;
    if norm_t_str == norm_q_str {
        bail!(
            "invalid quarantine record: quarantine_path {} equals target_path (R32 P1-02)",
            quarantine_path.display()
        );
    }
    let norm_t = Path::new(&norm_t_str);
    let norm_q = Path::new(&norm_q_str);
    let t_parent = norm_t
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let q_parent = norm_q
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if t_parent != q_parent {
        bail!(
            "invalid quarantine record: quarantine_path {} (parent {}) is not a sibling of target_path {} (parent {}) (R32 P1-02)",
            quarantine_path.display(),
            q_parent.display(),
            target_path.display(),
            t_parent.display()
        );
    }
    let q_fname = norm_q
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid quarantine filename {}", quarantine_path.display()))?;
    if !q_fname.starts_with('.') || !q_fname.contains(".rm-") {
        bail!(
            "invalid quarantine filename {} (must be a private .rm-* sibling; R32 P1-02)",
            quarantine_path.display()
        );
    }
    if q_fname.ends_with(".iso") || q_fname.ends_with(".iso2") {
        bail!(
            "invalid quarantine filename {} (cannot collide with reserved .iso/.iso2 isolation companion; R32 P1-02 / R33 P1-02)",
            quarantine_path.display()
        );
    }
    Ok(())
}

/// Validate a persisted quarantine state + `detached_dev_ino` pair (`R32` P1-02 / P1-04, `R33` P0-04 / P0-06):
/// - `None` (pre-detach intent), `Some(Failed)`, `Some(LegacyDetachFailed)`,
///   `Some(LegacyDetachedUnpinned)`: requires `detached_dev_ino.is_none()`.
/// - `Some(Detached)` / `Some(Unlinking)`: on Unix requires `detached_dev_ino.is_some()`.
/// - `Some(Disposed)`: allows `None` or the pinned `detached_dev_ino`.
pub(crate) fn validate_quarantine_state_fields(
    state: Option<QuarantineDetachState>,
    detached_dev_ino: Option<(u64, u64)>,
    context_label: &str,
) -> Result<()> {
    match state {
        None
        | Some(QuarantineDetachState::Failed)
        | Some(QuarantineDetachState::LegacyDetachFailed)
        | Some(QuarantineDetachState::LegacyDetachedUnpinned) => {
            if detached_dev_ino.is_some() {
                bail!(
                    "{context_label}: state {state:?} cannot carry detached_dev_ino {detached_dev_ino:?} (R32 P1-02)"
                );
            }
        }
        Some(QuarantineDetachState::Detached | QuarantineDetachState::Unlinking) => {
            #[cfg(unix)]
            if detached_dev_ino.is_none() {
                bail!(
                    "{context_label}: {state:?} state requires explicit Unix detached_dev_ino (R32 P0-01 / P1-02 / R33 P0-04)"
                );
            }
            #[cfg(not(unix))]
            let _ = detached_dev_ino;
        }
        Some(QuarantineDetachState::Disposed) => {}
    }
    Ok(())
}

/// Validate and apply one quarantine outcome transition `(cur_state, cur_id) -> (next_state, next_id)`
/// (`R32` P1-02 / P1-04, `R33` P0-04 / P0-06), rejecting contradictory transitions!
pub(crate) fn apply_quarantine_state_transition(
    cur_state: Option<QuarantineDetachState>,
    cur_id: Option<(u64, u64)>,
    next_state: QuarantineDetachState,
    next_id: Option<(u64, u64)>,
    context_label: &str,
) -> Result<(QuarantineDetachState, Option<(u64, u64)>)> {
    validate_quarantine_state_fields(Some(next_state), next_id, context_label)?;
    match (cur_state, next_state) {
        // Exact idempotent replay:
        (Some(QuarantineDetachState::Failed), QuarantineDetachState::Failed) => {
            Ok((QuarantineDetachState::Failed, None))
        }
        (
            Some(QuarantineDetachState::LegacyDetachFailed),
            QuarantineDetachState::LegacyDetachFailed,
        ) => Ok((QuarantineDetachState::LegacyDetachFailed, None)),
        (
            Some(QuarantineDetachState::LegacyDetachedUnpinned),
            QuarantineDetachState::LegacyDetachedUnpinned,
        ) => Ok((QuarantineDetachState::LegacyDetachedUnpinned, None)),
        (Some(QuarantineDetachState::Detached), QuarantineDetachState::Detached) => {
            if cur_id != next_id {
                bail!(
                    "{context_label}: conflicting Detached identities ({cur_id:?} vs {next_id:?}) (R32 P1-02)"
                );
            }
            Ok((QuarantineDetachState::Detached, cur_id))
        }
        (Some(QuarantineDetachState::Unlinking), QuarantineDetachState::Unlinking) => {
            if cur_id != next_id {
                bail!(
                    "{context_label}: conflicting Unlinking identities ({cur_id:?} vs {next_id:?}) (R33 P0-04)"
                );
            }
            Ok((QuarantineDetachState::Unlinking, cur_id))
        }
        (Some(QuarantineDetachState::Disposed), QuarantineDetachState::Disposed) => {
            if let (Some(a), Some(b)) = (cur_id, next_id)
                && a != b
            {
                bail!(
                    "{context_label}: conflicting Disposed identities ({a:?} vs {b:?}) (R32 P1-02)"
                );
            }
            Ok((QuarantineDetachState::Disposed, cur_id.or(next_id)))
        }
        // Valid forward transitions:
        (None, QuarantineDetachState::Failed) => Ok((QuarantineDetachState::Failed, None)),
        (None, QuarantineDetachState::LegacyDetachFailed) => {
            Ok((QuarantineDetachState::LegacyDetachFailed, None))
        }
        (None, QuarantineDetachState::Detached) => Ok((QuarantineDetachState::Detached, next_id)),
        (None, QuarantineDetachState::LegacyDetachedUnpinned) => {
            Ok((QuarantineDetachState::LegacyDetachedUnpinned, None))
        }
        (Some(QuarantineDetachState::LegacyDetachFailed), QuarantineDetachState::Disposed) => {
            Ok((QuarantineDetachState::Disposed, None))
        }
        (Some(QuarantineDetachState::LegacyDetachedUnpinned), QuarantineDetachState::Unlinking) => {
            Ok((QuarantineDetachState::Unlinking, next_id))
        }
        (Some(QuarantineDetachState::LegacyDetachedUnpinned), QuarantineDetachState::Disposed) => {
            Ok((QuarantineDetachState::Disposed, None))
        }
        (Some(QuarantineDetachState::Detached), QuarantineDetachState::Unlinking) => {
            if let (Some(a), Some(b)) = (cur_id, next_id)
                && a != b
            {
                bail!(
                    "{context_label}: Unlinking identity {b:?} contradicts Detached identity {a:?} (R33 P0-04)"
                );
            }
            Ok((QuarantineDetachState::Unlinking, cur_id.or(next_id)))
        }
        (
            Some(QuarantineDetachState::Detached | QuarantineDetachState::Unlinking),
            QuarantineDetachState::Disposed,
        ) => {
            if let (Some(a), Some(b)) = (cur_id, next_id)
                && a != b
            {
                bail!(
                    "{context_label}: Disposed identity {b:?} contradicts pinned identity {a:?} (R32 P1-02)"
                );
            }
            Ok((QuarantineDetachState::Disposed, cur_id.or(next_id)))
        }
        // Reject EVERY contradictory or skipped transition:
        _ => bail!(
            "{context_label}: illegal quarantine state transition {cur_state:?} -> {next_state:?} (R32 P1-02)"
        ),
    }
}

/// Strict check (`R32` P1-01): returns `Ok(true)` ONLY if `path` exists AND its `(dev, ino)`
/// matches one of `owned_ids` (or, on non-Unix when `owned_ids` is empty, if `path` exists).
/// Propagates non-`ENOENT` stat errors loudly!
pub(crate) fn path_holds_any_dev_ino_strict(path: &Path, owned_ids: &[(u64, u64)]) -> Result<bool> {
    #[cfg(unix)]
    {
        if owned_ids.is_empty() {
            return Ok(false);
        }
        let Some(cur_id) = stat_dev_ino_no_follow_strict(path)? else {
            return Ok(false);
        };
        Ok(owned_ids.contains(&cur_id))
    }
    #[cfg(not(unix))]
    {
        let _ = owned_ids;
        match fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e).with_context(|| format!("failed to stat {}", path.display())),
        }
    }
}

/// Explicit lifecycle phases for `.rm-*` / `.rm-swapback-*` quarantine detachment WAL records
/// (`R31` P0-B / `R32` P0-01 & P0-02) so restart recovery distinguishes:
/// - `BeforeDetach`: pre-detach intent,
/// - `DetachSucceeded { detached_dev_ino }`: non-replacing rename succeeded and pinned the exact
///   moved inode identity,
/// - `DetachFailed`: non-replacing rename failed strictly BEFORE mutating the directory (never
///   emitted on post-`linkat` partial fallback failures!),
/// - `Disposed`: the pinned detached object was verified-unlinked, restored, or preserved.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QuarantineDetachPhase {
    /// Persisted strictly BEFORE attempting non-replacing `rename(target -> quarantine_path)`.
    BeforeDetach,
    /// Persisted strictly AFTER `rename(target -> quarantine_path)` succeeded and pinned `detached_dev_ino`.
    DetachSucceeded { detached_dev_ino: (u64, u64) },
    /// Persisted strictly AFTER verifying the detached object matches expected identity/digest and
    /// strictly BEFORE final `unlinkat` destroys the inode (`R33` P0-04).
    PreUnlink { detached_dev_ino: (u64, u64) },
    /// Persisted strictly AFTER `rename(target -> quarantine_path)` failed strictly before mutation.
    DetachFailed,
    /// Persisted strictly AFTER the pinned detached object was unlinked, restored, or conflict-preserved.
    Disposed,
}

/// Content- AND inode-verified quarantine-rename removal (`P0-08`, `R7-P0-01`, `R8-P0-02`, `R9-02`, `R9-05`):
/// defaults `max_bytes` to `MAX_DRY_MASTER_BYTES` (2 GiB) so large Dry Masters never hit a spurious
/// 256 MiB ceiling while verifying `(st_dev, st_ino)`, `st_nlink == 1`, pre/post-read `fstat` stability,
/// and streamed SHA-256!
pub fn unlink_in_dir_fd_if_dev_ino_and_sha_with_wal<F>(
    path: &Path,
    expected_dev_ino: (u64, u64),
    expected_sha256: Option<&str>,
    before_quarantine_wal: F,
) -> Result<bool>
where
    F: FnOnce(&Path) -> Result<()>,
{
    unlink_in_dir_fd_if_dev_ino_and_sha_bounded_with_wal(
        path,
        expected_dev_ino,
        expected_sha256,
        MAX_DRY_MASTER_BYTES,
        before_quarantine_wal,
    )
}

/// Content- AND inode-verified quarantine-rename removal that notifies the caller across ALL THREE
/// `QuarantineDetachPhase` transitions (`BeforeDetach`, `DetachSucceeded`, `DetachFailed` — `R31`
/// P0-B) so recovery distinguishes confirmed failed detaches from completed detaches!
pub(crate) fn unlink_in_dir_fd_if_dev_ino_and_sha_with_wal_phases<F>(
    path: &Path,
    expected_dev_ino: (u64, u64),
    expected_sha256: Option<&str>,
    quarantine_wal: F,
) -> Result<bool>
where
    F: FnMut(&Path, QuarantineDetachPhase) -> Result<()>,
{
    #[cfg(unix)]
    let hooks = VerifyUnlinkHooks::default();
    unlink_in_dir_fd_if_dev_ino_and_sha_inner_phases(
        path,
        expected_dev_ino,
        expected_sha256,
        MAX_DRY_MASTER_BYTES,
        quarantine_wal,
        #[cfg(unix)]
        hooks,
    )
}

pub(crate) fn unlink_in_dir_fd_if_dev_ino_and_sha_bounded_with_wal<F>(
    path: &Path,
    expected_dev_ino: (u64, u64),
    expected_sha256: Option<&str>,
    max_bytes: u64,
    before_quarantine_wal: F,
) -> Result<bool>
where
    F: FnOnce(&Path) -> Result<()>,
{
    #[cfg(unix)]
    let hooks = VerifyUnlinkHooks::default();
    unlink_in_dir_fd_if_dev_ino_and_sha_inner(
        path,
        expected_dev_ino,
        expected_sha256,
        max_bytes,
        before_quarantine_wal,
        #[cfg(unix)]
        hooks,
    )
}

fn unlink_in_dir_fd_if_dev_ino_and_sha_inner<F>(
    path: &Path,
    expected_dev_ino: (u64, u64),
    expected_sha256: Option<&str>,
    max_bytes: u64,
    before_quarantine_wal: F,
    #[cfg(unix)] hooks: VerifyUnlinkHooks<'_>,
) -> Result<bool>
where
    F: FnOnce(&Path) -> Result<()>,
{
    let mut before_opt = Some(before_quarantine_wal);
    unlink_in_dir_fd_if_dev_ino_and_sha_inner_phases(
        path,
        expected_dev_ino,
        expected_sha256,
        max_bytes,
        |q_path, phase| {
            if phase == QuarantineDetachPhase::BeforeDetach
                && let Some(cb) = before_opt.take()
            {
                return cb(q_path);
            }
            Ok(())
        },
        #[cfg(unix)]
        hooks,
    )
}

fn unlink_in_dir_fd_if_dev_ino_and_sha_inner_phases<F>(
    path: &Path,
    expected_dev_ino: (u64, u64),
    expected_sha256: Option<&str>,
    max_bytes: u64,
    #[cfg_attr(not(unix), allow(unused_mut))] mut quarantine_wal: F,
    #[cfg(unix)] hooks: VerifyUnlinkHooks<'_>,
) -> Result<bool>
where
    F: FnMut(&Path, QuarantineDetachPhase) -> Result<()>,
{
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid filename for unlink {}", path.display()))?;

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::AsRawFd;
        let dir_fd = match open_dir_fd_contained(parent, None, false) {
            Ok(fd) => fd,
            Err(e) if is_anyhow_enoent(&e) => return Ok(false),
            Err(e) => return Err(e),
        };
        let leaf_c = CString::new(fname.as_bytes())?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let stat_rc = unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                leaf_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if stat_rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(false);
            }
            return Err(err).with_context(|| format!("failed to fstatat {}", path.display()));
        }
        if verify_dir_entry_matches_dev_ino_and_sha_inner(
            dir_fd.as_raw_fd(),
            &leaf_c,
            Some(expected_dev_ino),
            expected_sha256,
            max_bytes,
            expected_sha256.is_some(),
            false,
            None,
        )? != DirEntryOwnership::Matches
        {
            return Ok(false);
        }

        // Pre-check idle lock/open-FD exclusivity BEFORE detaching the live target (`R10-02` & Blocker #2/#3).
        #[cfg(test)]
        let skip_pre_open_fd = hooks.skip_open_fd_check_for_test;
        #[cfg(not(test))]
        let skip_pre_open_fd = false;
        if let Some(reason) =
            check_dir_entry_idle_no_lock_or_open_fd(dir_fd.as_raw_fd(), &leaf_c, skip_pre_open_fd)?
        {
            bail!(
                "retryable contention on {} before verified removal: {reason}",
                path.display()
            );
        }

        // Verify the destination filesystem supports non-replacing restoration BEFORE detaching
        // the live target so a race can always be put back safely (`R9-04` & `R10-09`).
        probe_noreplace_capability_in_dir_fd(dir_fd.as_raw_fd())?;

        // Journal bounded-length quarantine pathname BEFORE atomically detaching into a sibling
        // via strictly non-replacing rename (`R30` P0-02 / `R31` P0-B / `R32` P0-02)!
        let pfx = short_sibling_prefix(fname);
        let q_name = format!(".{pfx}.rm-{}", Uuid::new_v4());
        let q_path = parent.join(&q_name);
        quarantine_wal(&q_path, QuarantineDetachPhase::BeforeDetach)?;
        // R32 P0-04: Re-verify `leaf_c` STILL holds `expected_dev_ino` IMMEDIATELY AFTER the
        // `BeforeDetach` WAL callback and BEFORE `rename_noreplace(leaf_c -> q_c)` so a concurrent
        // replacement during WAL I/O is NEVER detached into `q_c`!
        let mut pre_det_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                leaf_c.as_ptr(),
                &mut pre_det_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            let wal_res = quarantine_wal(&q_path, QuarantineDetachPhase::DetachFailed);
            if err.raw_os_error() == Some(libc::ENOENT) {
                wal_res?;
                return Ok(false);
            }
            let wal_note = match wal_res {
                Ok(()) => String::new(),
                Err(we) => format!("; AND failed recording detach-failed WAL ({we:#})"),
            };
            return Err(err).with_context(|| {
                format!(
                    "failed pre-detach fstatat on {} after BeforeDetach WAL (R32 P0-04){wal_note}",
                    path.display()
                )
            });
        }
        #[allow(clippy::unnecessary_cast)]
        if (pre_det_st.st_dev as u64, pre_det_st.st_ino as u64) != expected_dev_ino {
            quarantine_wal(&q_path, QuarantineDetachPhase::DetachFailed)?;
            return Ok(false);
        }
        let q_c = CString::new(q_name.as_bytes())?;
        if let Err(rename_err) =
            atomic_rename_noreplace_in_dir_fd_outcome(dir_fd.as_raw_fd(), &leaf_c, &q_c)
        {
            match rename_err {
                NoreplaceRenameErr::BeforeMutation(err) => {
                    let wal_res = quarantine_wal(&q_path, QuarantineDetachPhase::DetachFailed);
                    if err.raw_os_error() == Some(libc::ENOENT) {
                        wal_res?;
                        return Ok(false);
                    }
                    let wal_note = match wal_res {
                        Ok(()) => String::new(),
                        Err(we) => format!("; AND failed recording detach-failed WAL ({we:#})"),
                    };
                    return Err(err).with_context(|| {
                        format!(
                            "failed to quarantine {} non-replacing to {} for verified removal (R30 P0-02 / R31 P0-B){wal_note}",
                            path.display(),
                            q_path.display()
                        )
                    });
                }
                NoreplaceRenameErr::PartialAfterLink(err) => {
                    // R32 P0-02: Fallback `linkat(leaf -> q)` SUCCEEDED before failing! NEVER
                    // record `DetachFailed` (which would skip alias cleanup on restart) — leave
                    // the intent ambiguous so recovery cleanly reconciles the 2-link alias!
                    let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                        Ok(()) => String::new(),
                        Err(se) => format!("; AND directory fsync failed ({se})"),
                    };
                    return Err(err).with_context(|| {
                        format!(
                            "partial hard-link fallback quarantining {} to {} (leaving WAL ambiguous for alias recovery; R32 P0-02){sync_note}",
                            path.display(),
                            q_path.display()
                        )
                    });
                }
            }
        }
        // R31 P0-C / R32 P0-01 / P0-04: Immediately pin the exact `(dev, ino)` of the object at
        // `q_c`. If `fstatat` fails OR `detached_id != expected_dev_ino` (ambiguous between a
        // sub-microsecond pre-rename writer and a post-rename occupant at `q_c`), leave the WAL
        // ambiguous (`None`), preserve `q_c` untouched, and fail closed without authorizing
        // unverified promotion or silent retirement!
        let mut det_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                q_c.as_ptr(),
                &mut det_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let st_err = std::io::Error::last_os_error();
            let sync_res = fsync_dir_fd_strict(dir_fd.as_raw_fd());
            let sync_note = match sync_res {
                Ok(()) => String::new(),
                Err(se) => format!("; directory fsync failed ({se})"),
            };
            return Err(st_err).with_context(|| {
                format!(
                    "failed to pin detached object identity at {} after quarantining {} (leaving WAL ambiguous and refusing unverified restore; R31 P0-C / R32 P0-01 / P0-04){sync_note}",
                    q_path.display(),
                    path.display()
                )
            });
        }
        #[allow(clippy::unnecessary_cast)]
        let detached_id: (u64, u64) = (det_st.st_dev as u64, det_st.st_ino as u64);
        if detached_id != expected_dev_ino {
            let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                Ok(()) => String::new(),
                Err(se) => format!("; AND directory fsync failed ({se})"),
            };
            bail!(
                "quarantined pathname {} holds unexpected inode {detached_id:?} != expected {expected_dev_ino:?} immediately after detaching {}; leaving WAL ambiguous and refusing unverified promotion (R32 P0-04){sync_note}",
                q_path.display(),
                path.display()
            );
        }

        let restore_detached_by_id = |src_c: &CString,
                                      src_display: &Path|
         -> std::result::Result<(), String> {
            let mut cur_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    src_c.as_ptr(),
                    &mut cur_st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                let e = std::io::Error::last_os_error();
                return Err(format!(
                    "failed to re-stat {} before restoring to {} ({e}); refusing unverified restore (R31 P0-C)",
                    src_display.display(),
                    path.display()
                ));
            }
            #[allow(clippy::unnecessary_cast)]
            let cur_id = (cur_st.st_dev as u64, cur_st.st_ino as u64);
            if cur_id != detached_id {
                return Err(format!(
                    "quarantine pathname {} now holds a different object ({cur_id:?} != detached {detached_id:?}); refusing to promote unrelated occupant into {} (R31 P0-C)",
                    src_display.display(),
                    path.display()
                ));
            }
            atomic_rename_noreplace_in_dir_fd(dir_fd.as_raw_fd(), src_c, &leaf_c)
                .map_err(|re| format!("restore to {} failed ({re})", path.display()))
        };

        // Helper that restores (when applicable), marks `Disposed` if restored after `detach_logged`,
        // fsyncs the parent dir, and bails preserving every compound error (`R30 P1-02 / R31 P0-C / R32 P1-03`).
        let finish_restore_and_bail = |reason: String,
                                       loc: VerifyUnlinkLocation,
                                       detach_logged: bool,
                                       wal_cb: &mut F|
         -> Result<bool> {
            match loc {
                VerifyUnlinkLocation::AlreadyDisposed => {
                    let sync_res = fsync_dir_fd_strict(dir_fd.as_raw_fd());
                    match sync_res {
                        Ok(()) => bail!("{reason}"),
                        Err(sync_err) => {
                            bail!("{reason}; AND failed syncing parent dir ({sync_err}) (R31 P0-C)")
                        }
                    }
                }
                VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name) => {
                    let iso_path = parent.join(&iso_name);
                    let sync_res = fsync_dir_fd_strict(dir_fd.as_raw_fd());
                    match sync_res {
                        Ok(()) => bail!(
                            "{reason}; isolated object preserved at {} (R32 P1-03)",
                            iso_path.display()
                        ),
                        Err(sync_err) => bail!(
                            "{reason}; isolated object preserved at {} AND failed syncing parent dir ({sync_err}) (R32 P1-03)",
                            iso_path.display()
                        ),
                    }
                }
                VerifyUnlinkLocation::AtName => {
                    // R32 P0-03: ALWAYS fsync `dir_fd` strictly BEFORE recording `Disposed`!
                    // Never persist terminal `Disposed` if the destination directory sync fails!
                    let restore_res = restore_detached_by_id(&q_c, &q_path);
                    let sync_res = fsync_dir_fd_strict(dir_fd.as_raw_fd());
                    let disp_res = if restore_res.is_ok() && sync_res.is_ok() && detach_logged {
                        wal_cb(&q_path, QuarantineDetachPhase::Disposed)
                    } else {
                        Ok(())
                    };
                    let disp_note = match disp_res {
                        Ok(()) => String::new(),
                        Err(de) => format!("; AND failed recording disposed WAL ({de:#})"),
                    };
                    match (restore_res, sync_res) {
                        (Ok(()), Ok(())) => bail!("{reason}{disp_note}"),
                        (Ok(()), Err(sync_err)) => bail!(
                            "{reason}; restored {} from {} BUT failed syncing parent dir ({sync_err}) (R30 P1-02 / R31 P0-C / R32 P0-03)",
                            path.display(),
                            q_path.display()
                        ),
                        (Err(restore_msg), Ok(())) => bail!(
                            "{reason}; quarantined object preserved at {} because {restore_msg} (R30 P1-02 / R31 P0-C)",
                            q_path.display()
                        ),
                        (Err(restore_msg), Err(sync_err)) => bail!(
                            "{reason}; quarantined object preserved at {} because {restore_msg} AND failed syncing parent dir ({sync_err}) (R30 P1-02 / R31 P0-C)",
                            q_path.display()
                        ),
                    }
                }
                VerifyUnlinkLocation::AtIso(iso_name) => {
                    // R32 P0-03: ALWAYS fsync `dir_fd` strictly BEFORE recording `Disposed`!
                    let iso_path = parent.join(&iso_name);
                    let iso_c = CString::new(iso_name.as_bytes())?;
                    let restore_res = restore_detached_by_id(&iso_c, &iso_path);
                    let sync_res = fsync_dir_fd_strict(dir_fd.as_raw_fd());
                    let disp_res = if restore_res.is_ok() && sync_res.is_ok() && detach_logged {
                        wal_cb(&q_path, QuarantineDetachPhase::Disposed)
                    } else {
                        Ok(())
                    };
                    let disp_note = match disp_res {
                        Ok(()) => String::new(),
                        Err(de) => format!("; AND failed recording disposed WAL ({de:#})"),
                    };
                    match (restore_res, sync_res) {
                        (Ok(()), Ok(())) => bail!(
                            "{reason}; restored {} directly from isolated sibling {}{disp_note} (R31 P0-C)",
                            path.display(),
                            iso_path.display()
                        ),
                        (Ok(()), Err(sync_err)) => bail!(
                            "{reason}; restored {} directly from isolated sibling {} BUT failed syncing parent dir ({sync_err}) (R31 P0-C / R32 P0-03)",
                            path.display(),
                            iso_path.display()
                        ),
                        (Err(restore_msg), Ok(())) => bail!(
                            "{reason}; isolated object preserved at {} because {restore_msg} (R31 P0-C)",
                            iso_path.display()
                        ),
                        (Err(restore_msg), Err(sync_err)) => bail!(
                            "{reason}; isolated object preserved at {} because {restore_msg} AND failed syncing parent dir ({sync_err}) (R31 P0-C)",
                            iso_path.display()
                        ),
                    }
                }
            }
        };

        // R31 P0-B / R32 P0-01: Durably record that `leaf_c -> q_c` succeeded TOGETHER WITH its
        // pinned `detached_dev_ino` BEFORE verification! If recording fails, restore `detached_id`!
        if let Err(wal_err) = quarantine_wal(
            &q_path,
            QuarantineDetachPhase::DetachSucceeded {
                detached_dev_ino: detached_id,
            },
        ) {
            return finish_restore_and_bail(
                format!(
                    "failed recording detach-succeeded WAL for {} -> {} ({wal_err:#}) (R31 P0-B / R32 P0-01)",
                    path.display(),
                    q_path.display()
                ),
                VerifyUnlinkLocation::AtName,
                false,
                &mut quarantine_wal,
            );
        }

        let mismatch_loc = if let Some(exp_sha) = expected_sha256 {
            // R10-02 / R30 P1-02 / R31 P0-C / R32 P1-03 / R33 P0-04: Verify + unlink while holding
            // open FD + exclusive FD guard, persisting `PreUnlink` strictly after post-isolation
            // hashing and strictly before `unlinkat` destroys the inode!
            let res = {
                let pre_unlink_logged = std::cell::Cell::new(false);
                let wal_cell = std::cell::RefCell::new(&mut quarantine_wal);
                let pre_unlink_gate = || -> Result<bool> {
                    if !pre_unlink_logged.replace(true) {
                        (wal_cell.borrow_mut())(
                            &q_path,
                            QuarantineDetachPhase::PreUnlink {
                                detached_dev_ino: detached_id,
                            },
                        )?;
                    }
                    Ok(true)
                };
                let mut effective_hooks = hooks;
                effective_hooks.post_iso_pre_unlink_gate = Some(&pre_unlink_gate);
                verify_and_unlink_regular_held_fd_detailed(
                    dir_fd.as_raw_fd(),
                    &q_c,
                    Some(&leaf_c),
                    pfx,
                    Some(expected_dev_ino),
                    None,
                    exp_sha,
                    max_bytes,
                    1,
                    effective_hooks,
                )
            };
            match res {
                Ok((VerifyUnlinkOutcome::Unlinked, _)) => {
                    fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                    quarantine_wal(&q_path, QuarantineDetachPhase::Disposed)?;
                    return Ok(true);
                }
                Ok((
                    VerifyUnlinkOutcome::RescuedConcurrentEdit {
                        rescued_name,
                        lease_broken,
                    },
                    _,
                )) => {
                    fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                    quarantine_wal(&q_path, QuarantineDetachPhase::Disposed)?;
                    if lease_broken {
                        bail!(
                            "concurrent open-FD edit rescued to {rescued_name} during verified removal of {} AND exclusive kernel write lease was broken (R33 P1-03)",
                            path.display()
                        );
                    }
                    return Ok(false);
                }
                Ok((VerifyUnlinkOutcome::BusyRetryable(reason), loc)) => {
                    return finish_restore_and_bail(
                        format!(
                            "retryable contention during verified removal of {}: {reason}",
                            path.display()
                        ),
                        loc,
                        true,
                        &mut quarantine_wal,
                    );
                }
                Ok((
                    VerifyUnlinkOutcome::AlreadyAbsent
                    | VerifyUnlinkOutcome::DifferentInode
                    | VerifyUnlinkOutcome::MismatchBeforeUnlink
                    | VerifyUnlinkOutcome::AbortedByGate,
                    loc,
                )) => loc,
                Err((ver_err, loc)) => {
                    return finish_restore_and_bail(
                        format!(
                            "verification error after detaching {} to {} ({ver_err:#}) (R30 P1-02 / R31 P0-C)",
                            path.display(),
                            q_path.display()
                        ),
                        loc,
                        true,
                        &mut quarantine_wal,
                    );
                }
            }
        } else {
            let q_matches = match verify_dir_entry_matches_dev_ino_and_sha_inner(
                dir_fd.as_raw_fd(),
                &q_c,
                Some(expected_dev_ino),
                None,
                max_bytes,
                false,
                false,
                None,
            ) {
                Ok(DirEntryOwnership::Matches) => true,
                Ok(_) => false,
                Err(ver_err) => {
                    return finish_restore_and_bail(
                        format!(
                            "verification error after detaching {} to {} ({ver_err:#}) (R30 P1-02 / R31 P0-C)",
                            path.display(),
                            q_path.display()
                        ),
                        VerifyUnlinkLocation::AtName,
                        true,
                        &mut quarantine_wal,
                    );
                }
            };
            if q_matches {
                quarantine_wal(
                    &q_path,
                    QuarantineDetachPhase::PreUnlink {
                        detached_dev_ino: detached_id,
                    },
                )?;
                unlinkat_checked(
                    dir_fd.as_raw_fd(),
                    &q_c,
                    &format!("quarantined {}", path.display()),
                )?;
                fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                quarantine_wal(&q_path, QuarantineDetachPhase::Disposed)?;
                return Ok(true);
            }
            VerifyUnlinkLocation::AtName
        };

        // Detached object was NOT our expected inode+content (concurrent replacement OR in-place
        // same-inode edit OR mid-read write raced in!): restore strictly by `detached_id` from
        // the exact surviving `mismatch_loc` (`R30 P1-02` / `R31 P0-C` / `R32 P1-03`)!
        match mismatch_loc {
            VerifyUnlinkLocation::AlreadyDisposed => {
                let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                    Ok(()) => String::new(),
                    Err(se) => format!("; AND failed syncing parent dir ({se})"),
                };
                bail!(
                    "detached object for {} was concurrently removed or replaced during verification; refusing unverified restoration (R32 P1-03){sync_note}",
                    path.display()
                );
            }
            VerifyUnlinkLocation::PreservedAtIsoNoRetry(iso_name) => {
                let iso_path = parent.join(&iso_name);
                let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                    Ok(()) => String::new(),
                    Err(se) => format!("; AND failed syncing parent dir ({se})"),
                };
                bail!(
                    "concurrent modification detected during verified removal of {}; isolated object preserved at {} (R32 P1-03){sync_note}",
                    path.display(),
                    iso_path.display()
                );
            }
            VerifyUnlinkLocation::AtName | VerifyUnlinkLocation::AtIso(_) => {
                let (src_c, src_path) = match mismatch_loc {
                    VerifyUnlinkLocation::AtIso(iso_name) => {
                        let p = parent.join(&iso_name);
                        (CString::new(iso_name.as_bytes())?, p)
                    }
                    _ => (q_c.clone(), q_path.clone()),
                };
                // R32 P0-03: ALWAYS fsync `dir_fd` strictly BEFORE recording `Disposed`!
                let restore_res = restore_detached_by_id(&src_c, &src_path);
                let sync_res = fsync_dir_fd_strict(dir_fd.as_raw_fd());
                let disp_res = if restore_res.is_ok() && sync_res.is_ok() {
                    quarantine_wal(&q_path, QuarantineDetachPhase::Disposed)
                } else {
                    Ok(())
                };
                match (restore_res, sync_res, disp_res) {
                    (Ok(()), Ok(()), Ok(())) => Ok(false),
                    (Ok(()), Ok(()), Err(de)) => Err(de).with_context(|| {
                        format!(
                            "restored {} from {} after mismatch BUT failed recording disposed WAL (R32 P0-01)",
                            path.display(),
                            src_path.display()
                        )
                    }),
                    (Ok(()), Err(sync_err), _) => Err(sync_err).with_context(|| {
                        format!(
                            "restored {} from {} after mismatch BUT failed syncing parent dir (Disposed not recorded; R30 P1-02 / R32 P0-03)",
                            path.display(),
                            src_path.display()
                        )
                    }),
                    (Err(restore_msg), Ok(()), _) => bail!(
                        "concurrent modification detected during verified removal of {} (object at {} not restored because {restore_msg})",
                        path.display(),
                        src_path.display()
                    ),
                    (Err(restore_msg), Err(sync_err), _) => bail!(
                        "concurrent modification detected during verified removal of {} (object at {} not restored because {restore_msg}) AND failed syncing parent dir ({sync_err}) (R30 P1-02)",
                        path.display(),
                        src_path.display()
                    ),
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (
            parent,
            fname,
            expected_dev_ino,
            expected_sha256,
            max_bytes,
            quarantine_wal,
        );
        unlink_in_dir_fd(path)
    }
}

/// Reconcile a journaled `.rm-*` quarantine object left behind by a crash during
/// `unlink_in_dir_fd_if_dev_ino_and_sha_with_wal` (`P0-08`, `R7-P0-01`, `R8-P0-02`, `R9-02`,
/// `R9-03`, `R9-05`, `R10-02`).
#[cfg(all(test, unix))]
pub(crate) fn reconcile_quarantine_unlink(
    target_path: &Path,
    quarantine_path: &Path,
    expected_dev_ino: (u64, u64),
    expected_sha256: Option<&str>,
) -> Result<()> {
    reconcile_quarantine_unlink_with_conflict_tags(
        target_path,
        quarantine_path,
        expected_dev_ino,
        expected_sha256,
        &[],
    )
}

/// Extended quarantine reconciliation that also reconciles interrupted secondary conflict
/// preservation (`linkat(.rm-swapback-* -> .recovered-conflict-<tag>)` crashing before
/// `unlinkat(.rm-swapback-*)`, `R20` Blocker #5) BEFORE attempting single-link unlink or restore!
#[cfg(all(test, unix))]
pub(crate) fn reconcile_quarantine_unlink_with_conflict_tags(
    target_path: &Path,
    quarantine_path: &Path,
    expected_dev_ino: (u64, u64),
    expected_sha256: Option<&str>,
    conflict_tags: &[&str],
) -> Result<()> {
    reconcile_quarantine_unlink_with_conflict_tags_and_detach_state(
        target_path,
        quarantine_path,
        expected_dev_ino,
        expected_sha256,
        conflict_tags,
        None,
        None,
    )
}

/// Detach-state- and identity-aware quarantine reconciliation (`R31` P0-B / `R32` P0-01, P1-01, P1-02):
/// - Validates `quarantine_path` shares the exact same parent directory as `target_path` (`R32` P1-02).
/// - `detach_state == Some(Failed | Disposed)`: returns `Ok(())` immediately without touching disk.
/// - Reconciles `.rm-*` AND `.rm-*.iso` jointly: when BOTH exist with distinct inodes (`R32` P1-01),
///   classifies `.rm-*.iso` directly against durable ownership (`expected_dev_ino`, `detached_dev_ino`)
///   without wedging on `EEXIST` against an independent occupant at `.rm-*`!
/// - Restores a non-matching inode back to `target_path` ONLY when positive durable inode proof
///   establishes ownership (`cur_id == expected_dev_ino` OR `detach_state == Some(Detached) &&
///   detached_dev_ino == Some(cur_id)` — `R32` P0-01)! Unrelated occupants are left untouched!
#[cfg(all(test, unix))]
pub(crate) fn reconcile_quarantine_unlink_with_conflict_tags_and_detach_state(
    target_path: &Path,
    quarantine_path: &Path,
    expected_dev_ino: (u64, u64),
    expected_sha256: Option<&str>,
    conflict_tags: &[&str],
    detach_state: Option<QuarantineDetachState>,
    detached_dev_ino: Option<(u64, u64)>,
) -> Result<()> {
    reconcile_quarantine_unlink_full(
        target_path,
        quarantine_path,
        expected_dev_ino,
        expected_sha256,
        expected_sha256.is_none(),
        conflict_tags,
        detach_state,
        detached_dev_ino,
        |_| Ok(()),
    )
}

/// Full ownership-, kind-, dual-occupancy-, and disposition-aware quarantine reconciliation
/// (`R31` P0-B / `R32` P0-01, P0-03, P0-04, P1-01, P1-02, P1-04):
/// - Validates same-parent sibling relationship, companion-name non-overlap, state/identity
///   consistency, and `expected_is_symlink` vs `expected_sha256` consistency BEFORE touching disk.
/// - `detach_state == Some(Failed | Disposed)`: returns `Ok(())` immediately without touching disk.
/// - Classifies ALL THREE sibling names (`.rm-*`, `.rm-*.iso`, `.rm-*.iso2`) BEFORE mutating any
///   of them — NEVER calling generic `recover_interrupted_iso_sibling` on unowned `.iso` occupants
///   or unrelated shared inodes (`R32` P1-01)!
/// - Authorizes ONLY the single authoritative inode (`detached_dev_ino` for `Detached`;
///   `expected_dev_ino` for `None`/`LegacyDetachedUnpinned`), runs secondary conflict-alias cleanup
///   strictly AFTER proving ownership, enforces `expected_is_symlink` before unlinking, and fails
///   closed when an ambiguous/legacy-unpinned record encounters an unknown occupant (`R32` P0-04).
/// - Invokes `on_phase` strictly AFTER `fsync_dir_fd_strict` succeeds so terminal `Disposed`
///   state becomes durable across repeated recovery passes (`R32` P0-03)!
#[allow(clippy::too_many_arguments)]
pub(crate) fn reconcile_quarantine_unlink_full<F>(
    target_path: &Path,
    quarantine_path: &Path,
    expected_dev_ino: (u64, u64),
    expected_sha256: Option<&str>,
    expected_is_symlink: bool,
    conflict_tags: &[&str],
    detach_state: Option<QuarantineDetachState>,
    detached_dev_ino: Option<(u64, u64)>,
    #[cfg_attr(not(unix), allow(unused_mut))] mut on_phase: F,
) -> Result<()>
where
    F: FnMut(QuarantineDetachPhase) -> Result<()>,
{
    validate_quarantine_same_parent(target_path, quarantine_path)?;
    validate_quarantine_state_fields(
        detach_state,
        detached_dev_ino,
        &format!("reconcile quarantine {}", quarantine_path.display()),
    )?;
    if expected_is_symlink && expected_sha256.is_some() {
        bail!(
            "invalid quarantine record for {}: is_symlink=true cannot carry regular-file SHA-256 (R32 P1-02)",
            quarantine_path.display()
        );
    }
    if !expected_is_symlink {
        match expected_sha256 {
            Some(sha) if is_hex_sha256(sha) => {}
            Some(bad) => bail!(
                "invalid quarantine record for {}: regular-file expected_sha256 `{bad}` is not a valid 64-hex SHA-256 (R33 P1-02)",
                quarantine_path.display()
            ),
            None => bail!(
                "invalid quarantine record for {}: regular-file quarantine unlink requires expected_sha256 (R32 P1-02)",
                quarantine_path.display()
            ),
        }
    }
    if matches!(
        detach_state,
        Some(QuarantineDetachState::Failed | QuarantineDetachState::Disposed)
    ) {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::AsRawFd;
        let parent = quarantine_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let q_fname = quarantine_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow!("invalid quarantine filename {}", quarantine_path.display()))?;
        let t_fname = target_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow!("invalid target filename {}", target_path.display()))?;
        let dir_fd = match open_dir_fd_contained(parent, None, false) {
            Ok(fd) => fd,
            Err(e) if is_anyhow_enoent(&e) => {
                if matches!(
                    detach_state,
                    Some(
                        QuarantineDetachState::Detached
                            | QuarantineDetachState::Unlinking
                            | QuarantineDetachState::LegacyDetachedUnpinned
                    )
                ) {
                    // R33 P0-03: Sync the nearest existing ancestor directory BEFORE persisting
                    // terminal `Disposed` when `parent` is observed absent!
                    let mut synced_ancestor = false;
                    for anc in parent.ancestors().skip(1) {
                        let anc_dir = if anc.as_os_str().is_empty() {
                            Path::new(".")
                        } else {
                            anc
                        };
                        match fsync_dir_strict(anc_dir) {
                            Ok(()) => {
                                synced_ancestor = true;
                                break;
                            }
                            Err(ae) if is_anyhow_enoent(&ae) => continue,
                            Err(ae) => {
                                return Err(ae).with_context(|| {
                                    format!(
                                        "failed syncing nearest existing ancestor {} before marking missing-parent quarantine {} Disposed (R33 P0-03)",
                                        anc_dir.display(),
                                        quarantine_path.display()
                                    )
                                });
                            }
                        }
                    }
                    if !synced_ancestor {
                        bail!(
                            "no existing ancestor directory could be synced for missing-parent quarantine {} before marking Disposed (R33 P0-03)",
                            quarantine_path.display()
                        );
                    }
                    on_phase(QuarantineDetachPhase::Disposed)?;
                }
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let q_c = CString::new(q_fname.as_bytes())?;
        let t_c = CString::new(t_fname.as_bytes())?;
        let iso_name = format!("{q_fname}.iso");
        let iso_c = CString::new(iso_name.as_bytes())?;
        let iso_path = parent.join(&iso_name);
        let iso2_name = format!("{q_fname}.iso2");
        let iso2_c = CString::new(iso2_name.as_bytes())?;
        let iso2_path = parent.join(&iso2_name);
        let pfx = short_sibling_prefix(t_fname);
        let q_hints: Vec<((u64, u64), &str, u32)> = expected_sha256
            .map(|sha| vec![(expected_dev_ino, sha, 0o600)])
            .unwrap_or_default();

        // R33 P0-06: Legacy Round-31 `detached: false` (`LegacyDetachFailed`) MUST NOT be skipped
        // unconditionally (because Round 31 could emit `detached: false` after a partial `linkat`
        // leaving a surviving 2-link alias pair!), AND MUST NOT promote or wedge on unrelated `X`!
        // Reconcile ONLY a positively verified 2-link or 3-link alias sharing `expected_dev_ino`
        // with `t_c`, leaving unrelated occupants completely untouched!
        if detach_state == Some(QuarantineDetachState::LegacyDetachFailed) {
            if !expected_is_symlink {
                let mut dropped_legacy_alias = false;
                for (comp_c, comp_path) in [(&iso2_c, &iso2_path), (&iso_c, &iso_path)] {
                    if drop_interrupted_three_link_iso_companion_if_exact(
                        dir_fd.as_raw_fd(),
                        &t_c,
                        &q_c,
                        comp_c,
                        comp_path,
                        expected_dev_ino,
                    )? {
                        dropped_legacy_alias = true;
                    }
                }
                for (entry_c, entry_path) in [
                    (&iso2_c, iso2_path.as_path()),
                    (&iso_c, iso_path.as_path()),
                    (&q_c, quarantine_path),
                ] {
                    if bracketed_same_inode_nlink_check_strict(
                        dir_fd.as_raw_fd(),
                        entry_c,
                        &t_c,
                        false,
                        Some(expected_dev_ino),
                        Some(2),
                        2,
                    )?
                    .is_some()
                    {
                        unlinkat_checked(
                            dir_fd.as_raw_fd(),
                            entry_c,
                            &format!(
                                "legacy Round-31 failed-detach surviving hard-link alias {}",
                                entry_path.display()
                            ),
                        )?;
                        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                        dropped_legacy_alias = true;
                    }
                }
                if dropped_legacy_alias {
                    fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                    on_phase(QuarantineDetachPhase::Disposed)?;
                }
            }
            return Ok(());
        }

        // Single authoritative inode identity (`R32` P0-04 / `R33` P0-04):
        // - `Detached` / `Unlinking`: ONLY `detached_dev_ino`.
        // - `None` / `LegacyDetachedUnpinned`: ONLY `expected_dev_ino`, and fail closed if an
        //   unknown occupant remains when `expected_dev_ino` is absent!
        let (owned_id, is_ambiguous_or_unpinned, is_unlinking_state) = match detach_state {
            Some(QuarantineDetachState::Detached) => (
                detached_dev_ino.ok_or_else(|| {
                    anyhow!(
                        "Detached quarantine {} missing Unix detached_dev_ino (R32 P0-01)",
                        quarantine_path.display()
                    )
                })?,
                false,
                false,
            ),
            Some(QuarantineDetachState::Unlinking) => (
                detached_dev_ino.ok_or_else(|| {
                    anyhow!(
                        "Unlinking quarantine {} missing Unix detached_dev_ino (R33 P0-04)",
                        quarantine_path.display()
                    )
                })?,
                false,
                true,
            ),
            None | Some(QuarantineDetachState::LegacyDetachedUnpinned) => {
                (expected_dev_ino, true, false)
            }
            Some(
                QuarantineDetachState::Failed
                | QuarantineDetachState::LegacyDetachFailed
                | QuarantineDetachState::Disposed,
            ) => {
                unreachable!("handled above")
            }
        };
        let current_state = std::cell::Cell::new(detach_state);
        let phase_cb = std::cell::RefCell::new(&mut on_phase);
        let emit_pre_unlink_once = || -> Result<()> {
            let st = current_state.get();
            if st == Some(QuarantineDetachState::Unlinking) {
                return Ok(());
            }
            if st.is_none() {
                (phase_cb.borrow_mut())(QuarantineDetachPhase::DetachSucceeded {
                    detached_dev_ino: owned_id,
                })?;
                current_state.set(Some(QuarantineDetachState::Detached));
            }
            (phase_cb.borrow_mut())(QuarantineDetachPhase::PreUnlink {
                detached_dev_ino: owned_id,
            })?;
            current_state.set(Some(QuarantineDetachState::Unlinking));
            Ok(())
        };

        let stat_entry_id = |c: &CString, display_p: &Path| -> Result<Option<(u64, u64)>> {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    c.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::ENOENT) {
                    return Ok(None);
                }
                return Err(e).with_context(|| {
                    format!("failed to stat quarantine sibling {}", display_p.display())
                });
            }
            #[allow(clippy::unnecessary_cast)]
            Ok(Some((st.st_dev as u64, st.st_ino as u64)))
        };

        // Helper reconciling ONE ownership-verified entry (`entry_c` MUST already hold `owned_id`!)
        let reconcile_owned_entry = |entry_c: &CString, entry_path: &Path| -> Result<bool> {
            let mut e_st: libc::stat = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    entry_c.as_ptr(),
                    &mut e_st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOENT) {
                    return Ok(false);
                }
                return Err(err).with_context(|| {
                    format!("failed to stat quarantine {}", entry_path.display())
                });
            }
            #[allow(clippy::unnecessary_cast)]
            let e_cur_id = (e_st.st_dev as u64, e_st.st_ino as u64);
            if e_cur_id != owned_id {
                return Ok(false);
            }
            // R20/R22 §2.5 / R32 P1-01: Secondary conflict-alias cleanup runs STRICTLY AFTER
            // proving `entry_c` holds `owned_id`!
            for tag in conflict_tags {
                let keep_name = format!(".{pfx}.recovered-conflict-{tag}");
                let keep_c = CString::new(keep_name.as_bytes())?;
                let mut keep_st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(
                        dir_fd.as_raw_fd(),
                        keep_c.as_ptr(),
                        &mut keep_st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } != 0
                {
                    let k_err = std::io::Error::last_os_error();
                    if k_err.raw_os_error() == Some(libc::ENOENT) {
                        continue;
                    }
                    return Err(k_err).with_context(|| {
                        format!(
                            "failed to stat secondary conflict sibling {keep_name} while reconciling {}",
                            entry_path.display()
                        )
                    });
                }
                if keep_st.st_dev == e_st.st_dev && keep_st.st_ino == e_st.st_ino {
                    if bracketed_same_inode_nlink_check_strict(
                        dir_fd.as_raw_fd(),
                        entry_c,
                        &keep_c,
                        true,
                        Some(owned_id),
                        Some(2),
                        2,
                    )?
                    .is_some()
                    {
                        unlinkat_checked(
                            dir_fd.as_raw_fd(),
                            entry_c,
                            &format!(
                                "interrupted secondary conflict-preserved alias {}",
                                entry_path.display()
                            ),
                        )?;
                        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                        return Ok(true);
                    }
                    bail!(
                        "quarantine alias {} shares the same inode as preserved secondary conflict {keep_name} with st_nlink != 2; refusing unsafe fallback (R22 §2.5)",
                        entry_path.display()
                    );
                }
            }
            // R9-03 / R32 P1-02 / R33 P1-02: Enforce declared `expected_is_symlink` against actual
            // disk kind BEFORE verification OR restoration — NEVER fall through to restoring a
            // contradicting file kind into `target_path`!
            let disk_is_symlink = (e_st.st_mode & libc::S_IFMT) == libc::S_IFLNK;
            let disk_is_regular = (e_st.st_mode & libc::S_IFMT) == libc::S_IFREG;
            if expected_is_symlink && !disk_is_symlink {
                bail!(
                    "quarantine record for {} declared is_symlink=true, but owned disk entry {} is not a symlink (mode={:#o}); refusing unsafe reconciliation or restoration (R33 P1-02)",
                    target_path.display(),
                    entry_path.display(),
                    e_st.st_mode & libc::S_IFMT
                );
            }
            if !expected_is_symlink && !disk_is_regular {
                bail!(
                    "quarantine record for {} declared regular file, but owned disk entry {} is not a regular file (mode={:#o}); refusing unsafe reconciliation or restoration (R33 P1-02)",
                    target_path.display(),
                    entry_path.display(),
                    e_st.st_mode & libc::S_IFMT
                );
            }
            if !expected_is_symlink && disk_is_regular {
                if let Some(exp_sha) = expected_sha256 {
                    let pre_unlink_gate = || -> Result<bool> {
                        emit_pre_unlink_once()?;
                        Ok(true)
                    };
                    match verify_and_unlink_regular_held_fd_inner(
                        dir_fd.as_raw_fd(),
                        entry_c,
                        Some(&t_c),
                        pfx,
                        Some(expected_dev_ino),
                        None,
                        exp_sha,
                        MAX_DRY_MASTER_BYTES,
                        1,
                        VerifyUnlinkHooks {
                            post_iso_pre_unlink_gate: Some(&pre_unlink_gate),
                            ..Default::default()
                        },
                    )? {
                        VerifyUnlinkOutcome::Unlinked | VerifyUnlinkOutcome::AlreadyAbsent => {
                            fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                            return Ok(true);
                        }
                        VerifyUnlinkOutcome::RescuedConcurrentEdit {
                            rescued_name,
                            lease_broken,
                        } => {
                            fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                            if lease_broken {
                                bail!(
                                    "concurrent open-FD edit rescued to {rescued_name} while reconciling {} for {} AND exclusive kernel write lease was broken (R33 P1-03)",
                                    entry_path.display(),
                                    target_path.display()
                                );
                            }
                            return Ok(true);
                        }
                        VerifyUnlinkOutcome::BusyRetryable(reason) => {
                            bail!(
                                "retryable contention reconciling quarantined file {} for {}: {reason}",
                                entry_path.display(),
                                target_path.display()
                            );
                        }
                        VerifyUnlinkOutcome::DifferentInode
                        | VerifyUnlinkOutcome::MismatchBeforeUnlink
                        | VerifyUnlinkOutcome::AbortedByGate => {}
                    }
                }
            } else if expected_is_symlink
                && disk_is_symlink
                && verify_dir_entry_matches_dev_ino_and_sha_inner(
                    dir_fd.as_raw_fd(),
                    entry_c,
                    Some(expected_dev_ino),
                    None,
                    MAX_DRY_MASTER_BYTES,
                    false,
                    false,
                    None,
                )? == DirEntryOwnership::Matches
            {
                emit_pre_unlink_once()?;
                unlinkat_checked(
                    dir_fd.as_raw_fd(),
                    entry_c,
                    &format!("quarantined symlink {}", entry_path.display()),
                )?;
                fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                return Ok(true);
            }
            // Re-stat `entry_c` fresh after verification confirming it STILL holds `owned_id`!
            let Some(post_id) = stat_entry_id(entry_c, entry_path)? else {
                return Ok(true);
            };
            if post_id != owned_id {
                return Ok(false);
            }
            // R33 P0-04: Once a quarantine record entered `Unlinking` (original file was already
            // verified unchanged and entered `unlinkat`), a surviving mismatched-digest entry at the
            // same `(dev, ino)` could be a post-unlink reused inode! NEVER restore it into vacant
            // `target_path` — fail closed preserving both untouched!
            if is_unlinking_state || current_state.get() == Some(QuarantineDetachState::Unlinking) {
                bail!(
                    "quarantine {} in Unlinking state holds inode {owned_id:?} failing digest/link verification (possible post-unlink inode reuse); refusing restoration into {} (R33 P0-04)",
                    entry_path.display(),
                    target_path.display()
                );
            }
            // R12 Blocker #4 & R19 Blocker #1: Drop a verified 2-link alias sharing inode with `t_c`.
            if disk_is_regular
                && bracketed_same_inode_nlink_check_strict(
                    dir_fd.as_raw_fd(),
                    entry_c,
                    &t_c,
                    false,
                    Some(owned_id),
                    Some(2),
                    2,
                )?
                .is_some()
            {
                unlinkat_checked(
                    dir_fd.as_raw_fd(),
                    entry_c,
                    &format!(
                        "restored quarantine hard-link alias {}",
                        entry_path.display()
                    ),
                )?;
                fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                return Ok(true);
            }
            match atomic_rename_noreplace_in_dir_fd(dir_fd.as_raw_fd(), entry_c, &t_c) {
                Ok(()) => {
                    fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                    Ok(true)
                }
                Err(e)
                    if e.raw_os_error() == Some(libc::EEXIST)
                        && q_fname.contains(".rm-swapback-")
                        && !conflict_tags.is_empty() =>
                {
                    let Some(q_now_id) = stat_entry_id(entry_c, entry_path)? else {
                        return Ok(true);
                    };
                    if q_now_id != owned_id {
                        return Ok(false);
                    }
                    let t_now_id = stat_entry_id(&t_c, target_path)?;
                    if t_now_id == Some(q_now_id) {
                        bail!(
                            "quarantined swapback {} still shares the same inode as occupied destination {} (st_nlink != 2); refusing conflict rename",
                            entry_path.display(),
                            target_path.display()
                        );
                    }
                    let keep_name = format!(".{pfx}.recovered-conflict-{}", conflict_tags[0]);
                    let keep_path = parent.join(&keep_name);
                    let keep_c = CString::new(keep_name.as_bytes())?;
                    preserve_conflict_noreplace_in_dir_fd_with_disposition(
                        dir_fd.as_raw_fd(),
                        entry_c,
                        &keep_c,
                        entry_path,
                        &keep_path,
                        Some(owned_id),
                        || Ok(()),
                    )?;
                    fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                    Ok(true)
                }
                Err(e) => Err(e).with_context(|| {
                    format!(
                        "quarantined object {} did not match expected inode/content and could not be restored non-replacing to {} (preserved on disk)",
                        entry_path.display(),
                        target_path.display()
                    )
                }),
            }
        };

        // R32 P1-01 / R33 P1-01: Classify ALL THREE paths (`q_c`, `iso_c`, `iso2_c`) STRICTLY
        // BEFORE touching any of them! Never rename an unowned `.iso`/`.iso2` into `q_c`, and
        // never unlink a link pair belonging to an unrelated inode!
        let q_id = stat_entry_id(&q_c, quarantine_path)?;
        let iso_id = stat_entry_id(&iso_c, &iso_path)?;
        let iso2_id = stat_entry_id(&iso2_c, &iso2_path)?;

        // Drop interrupted 3-link `(t_c, q_c, comp_c)` (`R33` P1-01) OR 2-link `(q_c, comp_c)`
        // fallback (`linkat(q -> iso/iso2)` before `unlinkat(q)`) ONLY when every link on
        // `owned_id` is positively accounted for!
        let mut dropped_owned_iso_link = false;
        for (comp_c, comp_path, comp_id) in
            [(&iso2_c, &iso2_path, iso2_id), (&iso_c, &iso_path, iso_id)]
        {
            if q_id == Some(owned_id) && comp_id == Some(owned_id) {
                if !expected_is_symlink
                    && drop_interrupted_three_link_iso_companion_if_exact(
                        dir_fd.as_raw_fd(),
                        &t_c,
                        &q_c,
                        comp_c,
                        comp_path,
                        owned_id,
                    )?
                {
                    dropped_owned_iso_link = true;
                } else if bracketed_same_inode_nlink_check_strict(
                    dir_fd.as_raw_fd(),
                    comp_c,
                    &q_c,
                    true,
                    Some(owned_id),
                    Some(2),
                    2,
                )?
                .is_some()
                {
                    unlinkat_checked(
                        dir_fd.as_raw_fd(),
                        comp_c,
                        &format!(
                            "interrupted owned quarantine isolation link {}",
                            comp_path.display()
                        ),
                    )?;
                    fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                    dropped_owned_iso_link = true;
                } else {
                    bail!(
                        "owned quarantine {} and isolation link {} share inode {owned_id:?} with unaccounted hard links (st_nlink != 2 and not exact 3-link with target); refusing unsafe cleanup (R32 P1-01 / R33 P1-01)",
                        quarantine_path.display(),
                        comp_path.display()
                    );
                }
            }
        }

        // Reconcile every path holding `owned_id` directly (restoring any frozen `0o400` mode on
        // `.iso`/`.iso2` before verification!), and track any unowned occupants without touching them!
        let mut disposed_any = dropped_owned_iso_link;
        let mut saw_unowned_occupant: Option<(&Path, (u64, u64))> = None;

        for (entry_c, entry_path, is_iso_comp) in [
            (&iso2_c, iso2_path.as_path(), true),
            (&iso_c, iso_path.as_path(), true),
            (&q_c, quarantine_path, false),
        ] {
            let Some(cur_id) = stat_entry_id(entry_c, entry_path)? else {
                continue;
            };
            if cur_id == owned_id {
                if is_iso_comp {
                    restore_frozen_single_link_mode_if_verified_in_dir_fd(
                        dir_fd.as_raw_fd(),
                        entry_c,
                        &q_hints,
                    )?;
                }
                if reconcile_owned_entry(entry_c, entry_path)? {
                    disposed_any = true;
                }
            } else if saw_unowned_occupant.is_none() {
                saw_unowned_occupant = Some((entry_path, cur_id));
            }
        }

        // R32 P0-04 / P1-04: If this record is ambiguous (`None`) or legacy unpinned
        // (`LegacyDetachedUnpinned`), our expected inode was NOT found, AND an unknown occupant
        // sits at `.rm-*`/`.iso`/`.iso2`, fail closed preserving BOTH the unknown occupant and the
        // recovery record (neither promoting nor silently retiring)!
        if is_ambiguous_or_unpinned
            && !disposed_any
            && let Some((occ_path, occ_id)) = saw_unowned_occupant
        {
            bail!(
                "ambiguous/unpinned quarantine {} holds unknown occupant {} (id={occ_id:?} != expected {owned_id:?}); refusing unverified promotion or silent WAL retirement (R32 P0-04 / P1-04)",
                quarantine_path.display(),
                occ_path.display()
            );
        }

        // R32 P0-03 / R33 P0-03: ALWAYS establish parent-directory durability via
        // `fsync_dir_fd_strict(dir_fd)` IMMEDIATELY BEFORE persisting terminal `Disposed` — EVEN
        // when all quarantine companions were already absent (e.g., retry after a prior restore
        // whose `fsync_dir_fd_strict` failed)!
        match current_state.get() {
            Some(
                QuarantineDetachState::Detached
                | QuarantineDetachState::Unlinking
                | QuarantineDetachState::LegacyDetachedUnpinned,
            ) => {
                fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                (phase_cb.borrow_mut())(QuarantineDetachPhase::Disposed)?;
            }
            None if disposed_any => {
                fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                (phase_cb.borrow_mut())(QuarantineDetachPhase::DetachSucceeded {
                    detached_dev_ino: owned_id,
                })?;
                (phase_cb.borrow_mut())(QuarantineDetachPhase::Disposed)?;
            }
            _ => {}
        }

        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (
            target_path,
            quarantine_path,
            expected_dev_ino,
            expected_sha256,
            expected_is_symlink,
            conflict_tags,
            detach_state,
            detached_dev_ino,
            on_phase,
        );
        Ok(())
    }
}

/// Result of attempting to atomically swap a displaced/quarantined object back into `dest`
/// (`R12` Blocker #3): distinguishes actual restoration from conflict-preservation so callers
/// NEVER mark a transaction `ROLLED_BACK` when unchanged transaction-owned `B` remains installed
/// (e.g., due to an extra hard link `st_nlink > 1`)!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SwapBackOutcome {
    /// `swap_path` was restored into `dest` (either into a vacant `dest` or by replacing
    /// verified transaction-owned `dest`).
    Restored,
    /// `dest` failed ownership/single-link verification, so `dest` was left intact and
    /// `swap_path` was preserved non-replacing under a `.recovered-conflict-*` sibling name.
    /// Callers MUST re-probe `dest` on disk before retiring recovery metadata!
    PreservedConflict,
}

/// Final O(1) bracketed metadata recheck for non-Unix conflict-copy retirement (`R29` P1-C):
/// confirms `swap_path` still exists as a regular file with exact `(len, modified)`, THEN ends
/// by confirming the retained `keep_path` STILL exists as a regular file with exact `(len,
/// modified)` immediately before removing `swap_path` (failing closed whenever `modified()` is
/// unavailable or either file drifted/disappeared!).
#[cfg(any(not(unix), test))]
pub(crate) fn verify_conflict_pair_metadata_bracketed(
    swap_path: &Path,
    keep_path: &Path,
    expected_meta: NonUnixFileMeta,
) -> Result<()> {
    let (exp_len, exp_mt) = expected_meta;
    if exp_mt.is_none() {
        bail!(
            "cannot establish non-Unix modification timestamp for conflict pair ({}, {}); failing closed (R29 P1-C)",
            keep_path.display(),
            swap_path.display()
        );
    }
    let sm = fs::symlink_metadata(swap_path).with_context(|| {
        format!(
            "swap alias {} disappeared before final bracketed conflict recheck (R29 P1-C)",
            swap_path.display()
        )
    })?;
    if sm.file_type().is_symlink()
        || !sm.is_file()
        || sm.len() != exp_len
        || sm.modified().ok() != exp_mt
    {
        bail!(
            "swap alias {} drifted before final bracketed conflict recheck; preserving both (R29 P1-C)",
            swap_path.display()
        );
    }
    let km = fs::symlink_metadata(keep_path).with_context(|| {
        format!(
            "retained conflict copy {} disappeared during final bracketed recheck; refusing to remove {} (R29 P1-C)",
            keep_path.display(),
            swap_path.display()
        )
    })?;
    if km.file_type().is_symlink()
        || !km.is_file()
        || km.len() != exp_len
        || km.modified().ok() != exp_mt
    {
        bail!(
            "retained conflict copy {} drifted during final bracketed recheck; refusing to remove {} (R29 P1-C)",
            keep_path.display(),
            swap_path.display()
        );
    }
    Ok(())
}

/// Post-callback non-Unix conflict-pair content AND bracketed metadata verification (`R30` P1-01):
/// re-hashes BOTH `keep_path` and `swap_path` stably after the disposition callback (catching
/// same-length, preserved-mtime content substitution!), then runs the final O(1) bracketed
/// metadata check ending with `keep_path` confirmation immediately before removing `swap_path`!
#[cfg(any(not(unix), test))]
pub(crate) fn verify_conflict_pair_content_and_metadata_for_retire(
    swap_path: &Path,
    keep_path: &Path,
    expected_sha: &str,
    expected_meta: NonUnixFileMeta,
) -> Result<()> {
    let (recheck_keep_sha, _, recheck_keep_meta) =
        stat_and_hash_regular_file_stable_with_meta_no_follow(keep_path, MAX_DRY_MASTER_BYTES)
            .with_context(|| {
                format!(
                    "retained conflict copy {} disappeared or became unreadable before removing {}; refusing to remove swap alias (R28 P1-07 / R30 P1-01)",
                    keep_path.display(),
                    swap_path.display()
                )
            })?;
    let (recheck_swap_sha, _, recheck_swap_meta) =
        stat_and_hash_regular_file_stable_with_meta_no_follow(swap_path, MAX_DRY_MASTER_BYTES)?;
    if !recheck_keep_sha.eq_ignore_ascii_case(expected_sha)
        || recheck_keep_meta != Some(expected_meta)
        || !recheck_swap_sha.eq_ignore_ascii_case(expected_sha)
        || recheck_swap_meta != Some(expected_meta)
    {
        bail!(
            "preserved conflict pair ({}, {}) changed content or metadata concurrently after disposition callback; refusing to remove swap alias (R27 §4 / R28 P1-07 / R30 P1-01)",
            keep_path.display(),
            swap_path.display()
        );
    }
    verify_conflict_pair_metadata_bracketed(swap_path, keep_path, expected_meta)
}

/// Non-replacing conflict preservation helper (`R18` Finding #3, `R29` P0-A): invokes
/// `before_retire` STRICTLY BEFORE vacating `swap_c`, re-verifies `swap_c`'s identity after the
/// durable callback, moves `swap_c -> keep_c` non-replacing, and on `EEXIST` with bracketed
/// same-inode `st_nlink >= 2` drops ONLY the redundant `swap_c` link cleanly!
#[cfg(unix)]
fn preserve_conflict_noreplace_in_dir_fd_with_disposition<F>(
    dir_fd: libc::c_int,
    swap_c: &std::ffi::CString,
    keep_c: &std::ffi::CString,
    swap_path: &Path,
    keep_path: &Path,
    expected_dev_ino: Option<(u64, u64)>,
    mut before_retire: F,
) -> Result<()>
where
    F: FnMut() -> Result<()>,
{
    let mut pre_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            dir_fd,
            swap_c.as_ptr(),
            &mut pre_st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "failed to stat swap sibling {} before conflict preservation (R29 P0-A)",
                swap_path.display()
            )
        });
    }
    #[allow(clippy::unnecessary_cast)]
    let observed_id = (pre_st.st_dev as u64, pre_st.st_ino as u64);
    if let Some(exp) = expected_dev_ino
        && observed_id != exp
    {
        bail!(
            "swap sibling {} identity {:?} does not match expected {:?} before conflict preservation at {}; preserving both (R29 P0-A)",
            swap_path.display(),
            observed_id,
            exp,
            keep_path.display()
        );
    }
    before_retire()?;
    let mut post_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            dir_fd,
            swap_c.as_ptr(),
            &mut post_st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
        || (post_st.st_dev, post_st.st_ino) != (pre_st.st_dev, pre_st.st_ino)
    {
        bail!(
            "swap sibling {} changed concurrently during disposition callback before conflict preservation at {}; preserving both (R29 P0-A)",
            swap_path.display(),
            keep_path.display()
        );
    }
    match atomic_rename_noreplace_in_dir_fd(dir_fd, swap_c, keep_c) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
            if bracketed_same_inode_nlink_check_strict(
                dir_fd,
                swap_c,
                keep_c,
                true,
                Some(observed_id),
                None,
                2,
            )?
            .is_some()
            {
                unlinkat_checked(
                    dir_fd,
                    swap_c,
                    &format!(
                        "interrupted two-name conflict preservation alias {}",
                        swap_path.display()
                    ),
                )?;
                return Ok(());
            }
            Err(e).with_context(|| {
                format!(
                    "failed to preserve unexpected displaced object {} at {}",
                    swap_path.display(),
                    keep_path.display()
                )
            })
        }
        Err(e) => Err(e).with_context(|| {
            format!(
                "failed to preserve unexpected displaced object {} at {}",
                swap_path.display(),
                keep_path.display()
            )
        }),
    }
}

/// Reconcile an interrupted fallback `linkat(swap_path, .recovered-conflict-{preserve_tag})`
/// transition on an `ExpectedPreimage` / `OurStaging` sibling when `dest` was independently
/// replaced (`R19` Blocker #5, `R29` P0-A / P1-C): invokes `before_unlink` strictly before
/// vacating `swap_path`, re-verifies the conflict pair, and drops ONLY the redundant `swap_path`!
pub(crate) fn unlink_interrupted_conflict_alias_if_preserved_with_disposition<F>(
    dest: &Path,
    swap_path: &Path,
    preserve_tag: &str,
    expected_dev_ino: (u64, u64),
    mut before_unlink: F,
) -> Result<bool>
where
    F: FnMut() -> Result<()>,
{
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let swap_parent = swap_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent != swap_parent {
        return Ok(false);
    }
    let Some(fname) = dest.file_name().and_then(|n| n.to_str()) else {
        return Ok(false);
    };
    let Some(sname) = swap_path.file_name().and_then(|n| n.to_str()) else {
        return Ok(false);
    };
    let pfx = short_sibling_prefix(fname);
    let keep_name = format!(".{pfx}.recovered-conflict-{preserve_tag}");
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::AsRawFd;
        let dir_fd = match open_dir_fd_contained(parent, None, false) {
            Ok(fd) => fd,
            Err(e) if is_anyhow_enoent(&e) => return Ok(false),
            Err(e) => return Err(e),
        };
        let swap_c = CString::new(sname.as_bytes())?;
        let keep_c = CString::new(keep_name.as_bytes())?;
        // R22 §2.5: Distinguish genuinely absent conflict copy (`ENOENT` -> `Ok(false)`) from
        // stat errors (`EIO` -> `Err`) AND from a proven shared conflict inode with `st_nlink != 2`
        // (e.g., 3rd external hard link -> `Err` instead of returning `Ok(false)` and letting the
        // caller publish the conflict inode into a vacant destination!).
        let mut s_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                swap_c.as_ptr(),
                &mut s_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(false);
            }
            return Err(err).with_context(|| {
                format!(
                    "failed to stat swap alias {} during conflict-alias recognition",
                    swap_path.display()
                )
            });
        }
        let mut k_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                keep_c.as_ptr(),
                &mut k_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(false);
            }
            return Err(err).with_context(|| {
                format!(
                    "failed to stat conflict copy {keep_name} during conflict-alias recognition"
                )
            });
        }
        if s_st.st_dev != k_st.st_dev || s_st.st_ino != k_st.st_ino {
            return Ok(false);
        }
        if bracketed_same_inode_nlink_check_strict(
            dir_fd.as_raw_fd(),
            &swap_c,
            &keep_c,
            true,
            Some(expected_dev_ino),
            Some(2),
            2,
        )?
        .is_some()
        {
            before_unlink()?;
            if bracketed_same_inode_nlink_check_strict(
                dir_fd.as_raw_fd(),
                &swap_c,
                &keep_c,
                true,
                Some(expected_dev_ino),
                Some(2),
                2,
            )?
            .is_none()
            {
                bail!(
                    "private swap alias {} drifted during disposition callback before conflict-pair unlink with {keep_name} (R29 P0-A)",
                    swap_path.display()
                );
            }
            unlinkat_checked(
                dir_fd.as_raw_fd(),
                &swap_c,
                &format!(
                    "interrupted conflict-preserved hard-link alias {}",
                    swap_path.display()
                ),
            )?;
            fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
            return Ok(true);
        }
        bail!(
            "private swap alias {} still shares the same inode as preserved conflict copy {keep_name} with st_nlink != 2 (or drifted concurrently); refusing to misclassify or publish into {} (R22 §2.5)",
            swap_path.display(),
            dest.display()
        );
    }
    #[cfg(not(unix))]
    {
        let _ = (sname, expected_dev_ino);
        let keep_path = parent.join(&keep_name);
        let (Ok(km), Ok(sm)) = (
            fs::symlink_metadata(&keep_path),
            fs::symlink_metadata(swap_path),
        ) else {
            return Ok(false);
        };
        let (k_mt, s_mt) = (km.modified().ok(), sm.modified().ok());
        if km.file_type().is_symlink()
            || !km.is_file()
            || sm.file_type().is_symlink()
            || !sm.is_file()
            || km.len() != sm.len()
            || k_mt.is_none()
            || k_mt != s_mt
        {
            return Ok(false);
        }
        let (keep_sha, _, keep_meta) = stat_and_hash_regular_file_stable_with_meta_no_follow(
            &keep_path,
            MAX_DRY_MASTER_BYTES,
        )?;
        let (swap_sha, _, swap_meta) =
            stat_and_hash_regular_file_stable_with_meta_no_follow(swap_path, MAX_DRY_MASTER_BYTES)?;
        if !keep_sha.eq_ignore_ascii_case(&swap_sha) || keep_meta != swap_meta {
            return Ok(false);
        }
        let Some(verified_meta) = keep_meta else {
            return Ok(false);
        };
        before_unlink()?;
        // R30 P1-01 / R29 P1-C: Re-verify BOTH conflict files' stable SHA-256 + metadata after
        // disposition callback (catching same-length preserved-mtime substitutions!), then run the
        // final O(1) bracketed metadata recheck ending with `keep_path` immediately before unlink!
        verify_conflict_pair_content_and_metadata_for_retire(
            swap_path,
            &keep_path,
            &keep_sha,
            verified_meta,
        )?;
        fs::remove_file(swap_path)?;
        fsync_dir_strict(parent)?;
        Ok(true)
    }
}

#[cfg(all(test, unix))]
pub(crate) fn unlink_interrupted_conflict_alias_if_preserved(
    dest: &Path,
    swap_path: &Path,
    preserve_tag: &str,
    expected_dev_ino: (u64, u64),
) -> Result<bool> {
    unlink_interrupted_conflict_alias_if_preserved_with_disposition(
        dest,
        swap_path,
        preserve_tag,
        expected_dev_ino,
        || Ok(()),
    )
}

/// Atomically restore a displaced/quarantined object (`swap_path`) BACK into `dest` during crash
/// recovery (`R7-P0-01`, `R8-P0-01`, `R9-04`, `R9-05`, `R12` Blocker #3):
/// - When `dest` is vacant (`ENOENT`), immediately restores `swap_path -> dest` via strictly
///   non-replacing `atomic_rename_noreplace_in_dir_fd` WITHOUT requiring `RENAME_SWAP`!
/// - When `dest` exists, exchanges atomically via `RENAME_SWAP` / `RENAME_EXCHANGE` (or, on
///   unsupported filesystems, probes non-replacing capability FIRST, journals `.rm-swapback-*`
///   via `before_secondary_detach` BEFORE `renameat`, verifies stability+inode+SHA, restores
///   `swap_path -> dest` non-replacing, and unlinks `.rm-swapback-*`!).
/// - If a 4th writer raced into `dest` or `dest` failed single-link ownership verification, leaves
///   `dest` intact, preserves `swap_path` non-replacing under
///   `.{pfx}.recovered-conflict-{preserve_tag}`, and returns `SwapBackOutcome::PreservedConflict`!
#[allow(clippy::too_many_arguments)]
pub(crate) fn swap_back_displaced_if_dest_owned_with_wal_and_disposition<F, G>(
    dest: &Path,
    swap_path: &Path,
    expected_dest_dev_ino: Option<(u64, u64)>,
    expected_dest_sha: &str,
    expected_swap_dev_ino: (u64, u64),
    expected_swap_sha: Option<&str>,
    restore_mode: Option<(&str, u32)>,
    preserve_tag: &str,
    secondary_detach_wal: F,
    before_verified_displaced_unlink: G,
) -> Result<SwapBackOutcome>
where
    F: FnMut(&Path, (u64, u64), QuarantineDetachPhase) -> Result<()>,
    G: FnMut() -> Result<()>,
{
    swap_back_displaced_if_dest_owned_with_all_hooks_and_disposition(
        dest,
        swap_path,
        expected_dest_dev_ino,
        expected_dest_sha,
        expected_swap_dev_ino,
        expected_swap_sha,
        restore_mode,
        preserve_tag,
        true,
        true,
        secondary_detach_wal,
        before_verified_displaced_unlink,
        None,
        None,
    )
}

#[cfg(all(test, unix))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn swap_back_displaced_if_dest_owned_inner<F>(
    dest: &Path,
    swap_path: &Path,
    expected_dest_dev_ino: Option<(u64, u64)>,
    expected_dest_sha: &str,
    expected_swap_dev_ino: (u64, u64),
    restore_mode: Option<(&str, u32)>,
    preserve_tag: &str,
    allow_exchange: bool,
    before_secondary_detach: F,
) -> Result<SwapBackOutcome>
where
    F: FnMut(&Path, (u64, u64)) -> Result<()>,
{
    swap_back_displaced_if_dest_owned_with_hooks(
        dest,
        swap_path,
        expected_dest_dev_ino,
        expected_dest_sha,
        expected_swap_dev_ino,
        restore_mode,
        preserve_tag,
        allow_exchange,
        before_secondary_detach,
        None,
    )
}

#[cfg(all(test, unix))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn swap_back_displaced_if_dest_owned_strict_occupied_with_wal<F>(
    dest: &Path,
    swap_path: &Path,
    expected_dest_dev_ino: Option<(u64, u64)>,
    expected_dest_sha: &str,
    expected_swap_dev_ino: (u64, u64),
    restore_mode: Option<(&str, u32)>,
    preserve_tag: &str,
    mut before_secondary_detach: F,
) -> Result<SwapBackOutcome>
where
    F: FnMut(&Path, (u64, u64)) -> Result<()>,
{
    swap_back_displaced_if_dest_owned_strict_occupied_with_wal_and_disposition(
        dest,
        swap_path,
        expected_dest_dev_ino,
        expected_dest_sha,
        expected_swap_dev_ino,
        restore_mode,
        preserve_tag,
        |rm_path, id, phase| {
            if phase == QuarantineDetachPhase::BeforeDetach {
                before_secondary_detach(rm_path, id)
            } else {
                Ok(())
            }
        },
        || Ok(()),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn swap_back_displaced_if_dest_owned_strict_occupied_with_wal_and_disposition<F, G>(
    dest: &Path,
    swap_path: &Path,
    expected_dest_dev_ino: Option<(u64, u64)>,
    expected_dest_sha: &str,
    expected_swap_dev_ino: (u64, u64),
    restore_mode: Option<(&str, u32)>,
    preserve_tag: &str,
    secondary_detach_wal: F,
    before_verified_displaced_unlink: G,
) -> Result<SwapBackOutcome>
where
    F: FnMut(&Path, (u64, u64), QuarantineDetachPhase) -> Result<()>,
    G: FnMut() -> Result<()>,
{
    swap_back_displaced_if_dest_owned_with_all_hooks_and_disposition(
        dest,
        swap_path,
        expected_dest_dev_ino,
        expected_dest_sha,
        expected_swap_dev_ino,
        restore_mode.map(|(s, _)| s),
        restore_mode,
        preserve_tag,
        true,
        false,
        secondary_detach_wal,
        before_verified_displaced_unlink,
        None,
        None,
    )
}

#[cfg(all(test, unix))]
#[allow(clippy::too_many_arguments)]
fn swap_back_displaced_if_dest_owned_with_hooks<F>(
    dest: &Path,
    swap_path: &Path,
    expected_dest_dev_ino: Option<(u64, u64)>,
    expected_dest_sha: &str,
    expected_swap_dev_ino: (u64, u64),
    restore_mode: Option<(&str, u32)>,
    preserve_tag: &str,
    allow_exchange: bool,
    mut before_secondary_detach: F,
    after_fallback_publish_hook: Option<&dyn Fn(&Path)>,
) -> Result<SwapBackOutcome>
where
    F: FnMut(&Path, (u64, u64)) -> Result<()>,
{
    swap_back_displaced_if_dest_owned_with_all_hooks_and_disposition(
        dest,
        swap_path,
        expected_dest_dev_ino,
        expected_dest_sha,
        expected_swap_dev_ino,
        restore_mode.map(|(s, _)| s),
        restore_mode,
        preserve_tag,
        allow_exchange,
        true,
        |rm_path, id, phase| {
            if phase == QuarantineDetachPhase::BeforeDetach {
                before_secondary_detach(rm_path, id)
            } else {
                Ok(())
            }
        },
        || Ok(()),
        after_fallback_publish_hook,
        None,
    )
}

#[cfg(all(test, unix))]
#[allow(clippy::too_many_arguments)]
fn swap_back_displaced_if_dest_owned_with_all_hooks<F>(
    dest: &Path,
    swap_path: &Path,
    expected_dest_dev_ino: Option<(u64, u64)>,
    expected_dest_sha: &str,
    expected_swap_dev_ino: (u64, u64),
    restore_mode: Option<(&str, u32)>,
    preserve_tag: &str,
    allow_exchange: bool,
    allow_vacant_dest: bool,
    mut before_secondary_detach: F,
    after_fallback_publish_hook: Option<&dyn Fn(&Path)>,
    target_recheck_errno: Option<i32>,
) -> Result<SwapBackOutcome>
where
    F: FnMut(&Path, (u64, u64)) -> Result<()>,
{
    swap_back_displaced_if_dest_owned_with_all_hooks_and_disposition(
        dest,
        swap_path,
        expected_dest_dev_ino,
        expected_dest_sha,
        expected_swap_dev_ino,
        restore_mode.map(|(s, _)| s),
        restore_mode,
        preserve_tag,
        allow_exchange,
        allow_vacant_dest,
        |rm_path, id, phase| {
            if phase == QuarantineDetachPhase::BeforeDetach {
                before_secondary_detach(rm_path, id)
            } else {
                Ok(())
            }
        },
        || Ok(()),
        after_fallback_publish_hook,
        target_recheck_errno,
    )
}

#[allow(clippy::too_many_arguments)]
fn swap_back_displaced_if_dest_owned_with_all_hooks_and_disposition<F, G>(
    dest: &Path,
    swap_path: &Path,
    expected_dest_dev_ino: Option<(u64, u64)>,
    expected_dest_sha: &str,
    expected_swap_dev_ino: (u64, u64),
    expected_swap_sha: Option<&str>,
    restore_mode: Option<(&str, u32)>,
    preserve_tag: &str,
    allow_exchange: bool,
    allow_vacant_dest: bool,
    #[cfg_attr(not(unix), allow(unused_mut))] mut secondary_detach_wal: F,
    before_verified_displaced_unlink: G,
    after_fallback_publish_hook: Option<&dyn Fn(&Path)>,
    target_recheck_errno: Option<i32>,
) -> Result<SwapBackOutcome>
where
    F: FnMut(&Path, (u64, u64), QuarantineDetachPhase) -> Result<()>,
    G: FnMut() -> Result<()>,
{
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::AsRawFd;
        let parent = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let fname = dest
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow!("invalid dest filename {}", dest.display()))?;
        let sname = swap_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow!("invalid swap filename {}", swap_path.display()))?;
        let dir_fd = open_dir_fd_contained(parent, None, false)?;
        let target_c = CString::new(fname.as_bytes())?;
        let swap_c = CString::new(sname.as_bytes())?;
        let pfx = short_sibling_prefix(fname);

        // Verify `swap_path` still holds the expected displaced inode before moving.
        let mut s_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                swap_c.as_ptr(),
                &mut s_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            bail!(
                "expected displaced object at {} disappeared during recovery",
                swap_path.display()
            );
        }
        #[allow(clippy::unnecessary_cast)]
        if (s_st.st_dev as u64, s_st.st_ino as u64) != expected_swap_dev_ino {
            bail!(
                "displaced object at {} changed identity during recovery; preserving for manual inspection",
                swap_path.display()
            );
        }
        // R14/R18 Blocker #2 (Finding #7): Strictly restore a frozen `0400` mode ONLY on a single
        // held FD proving `S_IFREG`, `mode == 0400`, `st_nlink == 1`, `(dev, ino)` match, 2-pass
        // streamed SHA-256 match, AND post-hash `fstat` stability — NEVER altering permissions on
        // a shared/multi-link or independently edited inode!
        if let Some((exp_swap_sha, mode_bits)) = restore_mode {
            restore_frozen_single_link_mode_if_verified_in_dir_fd(
                dir_fd.as_raw_fd(),
                &swap_c,
                &[(expected_swap_dev_ino, exp_swap_sha, mode_bits)],
            )?;
        }

        let effective_swap_sha = expected_swap_sha.or_else(|| restore_mode.map(|(s, _)| s));
        let disp_cb = std::cell::RefCell::new(before_verified_displaced_unlink);
        let record_disposition = || -> Result<()> { (disp_cb.borrow_mut())() };

        let preserve_swap_conflict = || -> Result<SwapBackOutcome> {
            let keep_name = format!(".{pfx}.recovered-conflict-{preserve_tag}");
            let keep_path = parent.join(&keep_name);
            let keep_c = CString::new(keep_name.as_bytes())?;
            preserve_conflict_noreplace_in_dir_fd_with_disposition(
                dir_fd.as_raw_fd(),
                &swap_c,
                &keep_c,
                swap_path,
                &keep_path,
                Some(expected_swap_dev_ino),
                &record_disposition,
            )?;
            fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
            Ok(SwapBackOutcome::PreservedConflict)
        };

        // Shared same-inode guard covering BOTH initial occupied `target_c` AND `ENOENT -> EEXIST`
        // fallthrough (`R12` #4, `R18` #8, `R19` #8, `R20` #6, `R28` P0-02), handling both `S_IFREG`
        // and `S_IFLNK`, persisting durable disposition BEFORE unlinking `swap_c`, and failing
        // closed on ANY non-`ENOENT` `fstatat` error (e.g., `EIO`)!
        let handle_same_inode_target_and_swap = || -> Result<Option<SwapBackOutcome>> {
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
                &swap_c,
                &target_c,
                true,
                Some(expected_swap_dev_ino),
                Some(2),
                2,
            )?
            .is_some()
            {
                // R28 P0-02: Persist durable disposition STRICTLY BEFORE unlinking the shared
                // same-inode alias `swap_c`, then re-verify `st_nlink == 2` + same inode!
                record_disposition()?;
                if bracketed_same_inode_nlink_check_strict(
                    dir_fd.as_raw_fd(),
                    &swap_c,
                    &target_c,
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
                unlinkat_checked(
                    dir_fd.as_raw_fd(),
                    &swap_c,
                    &format!("restored swap hard-link alias {}", swap_path.display()),
                )?;
                fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                if let Some((exp_swap_sha, mode_bits)) = restore_mode {
                    restore_frozen_single_link_mode_if_verified_in_dir_fd(
                        dir_fd.as_raw_fd(),
                        &target_c,
                        &[(expected_swap_dev_ino, exp_swap_sha, mode_bits)],
                    )?;
                }
                return Ok(Some(SwapBackOutcome::Restored));
            }
            bail!(
                "private swap alias {} still shares the exact same inode as destination {} with st_nlink != 2 (or drifted concurrently); refusing to rename into conflict file or retire recovery metadata (R18/R19 Finding #8)",
                swap_path.display(),
                dest.display()
            );
        };

        // R25/R26/R27 §3.4 / R28 P1-01 / R29 P1-A: Define source revalidation BEFORE the FIRST
        // vacant-destination branch so EVERY restoration path verifies `swap_c` still holds exact
        // `(expected_swap_dev_ino, exp_swap_sha)` with TWO-PASS confirming hash whenever expected
        // content SHA is known (even if `restore_mode` is `None`!), OR unchanged `(dev, ino, size,
        // mtime, ctime)` for opaque unexpected swaps!
        let swap_still_matches = || -> Result<bool> {
            if let Some(exp_swap_sha) = effective_swap_sha {
                // Note: `require_single_link = false` permits legitimate multi-linked user preimages
                // (`st_nlink >= 2`, preserving frozen `0o400` in `pending_modes.jsonl` per R18 #7),
                // while `confirm_second_pass = true` enforces full two-pass SHA confirmation!
                return Ok(verify_dir_entry_matches_dev_ino_and_sha_inner(
                    dir_fd.as_raw_fd(),
                    &swap_c,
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
        };

        // R8-P0-01: Check vacant destination FIRST before attempting `RENAME_SWAP`!
        let mut t_st: libc::stat = unsafe { std::mem::zeroed() };
        let t_stat_rc = unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                target_c.as_ptr(),
                &mut t_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if t_stat_rc < 0 {
            let stat_err = std::io::Error::last_os_error();
            if stat_err.raw_os_error() == Some(libc::ENOENT) {
                if !allow_vacant_dest {
                    // R24 §3.2: Never install an unexpected/unproven 3rd-party object into a
                    // vacant destination; preserve it safely as a conflict copy!
                    return preserve_swap_conflict();
                }
                // R28 P0-01: Persist durable disposition STRICTLY BEFORE vacating `swap_c` into
                // vacant `target_c`, then revalidate `swap_c` (catching drift during callback)!
                record_disposition()?;
                #[cfg(test)]
                TEST_SWAP_BACK_PRE_VACANT_HOOK.with(|cell| {
                    if let Some(cb) = cell.borrow_mut().as_mut() {
                        cb();
                    }
                });
                if !swap_still_matches()? {
                    bail!(
                        "swap sibling {} changed concurrently before first vacant-destination restore for {}; preserving both (R27 §3.4 / R28 P0-01/P1-01)",
                        swap_path.display(),
                        dest.display()
                    );
                }
                match atomic_rename_noreplace_in_dir_fd(dir_fd.as_raw_fd(), &swap_c, &target_c) {
                    Ok(()) => {
                        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                        return Ok(SwapBackOutcome::Restored);
                    }
                    Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
                        if let Some(outcome) = handle_same_inode_target_and_swap()? {
                            return Ok(outcome);
                        }
                        // R29 P0-B: NEVER fall through from a post-disposition vacant attempt into
                        // an occupied `RENAME_SWAP`! Fail closed preserving BOTH names for fresh
                        // classification on retry!
                        bail!(
                            "vacant destination {} became occupied by a distinct inode after recording vacant-restore disposition for {}; preserving both without exchange for fresh retry (R29 P0-B)",
                            dest.display(),
                            swap_path.display()
                        );
                    }
                    Err(e) => {
                        return Err(e).with_context(|| {
                            format!(
                                "failed to restore displaced object {} into vacant {}",
                                swap_path.display(),
                                dest.display()
                            )
                        });
                    }
                }
            } else {
                return Err(stat_err)
                    .with_context(|| format!("failed to stat {} during recovery", dest.display()));
            }
        } else if let Some(outcome) = handle_same_inode_target_and_swap()? {
            return Ok(outcome);
        }

        // Pre-check occupied destination idle (`flock` + zero other open FDs) BEFORE exchanging
        // or detaching it during recovery (`R10-02` & Blocker #2/#3).
        if let Some(reason) =
            check_dir_entry_idle_no_lock_or_open_fd(dir_fd.as_raw_fd(), &target_c, false)?
        {
            bail!(
                "retryable contention on {} during recovery swap-back: {reason}",
                dest.display()
            );
        }

        // R24/R25 §3.2 & §4.1: When `allow_vacant_dest == false` (restoring an unexpected 3rd-party
        // `C`), verify `target_c` STILL holds our exact staged `(expected_dest_dev_ino,
        // expected_dest_sha)` AND immediately re-verify `swap_c` STILL holds `expected_swap_dev_ino`
        // BEFORE attempting `RENAME_SWAP`!
        #[cfg(test)]
        TEST_SWAP_BACK_PRE_EXCHANGE_HOOK.with(|cell| {
            if let Some(cb) = cell.borrow_mut().as_mut() {
                cb();
            }
        });
        if !allow_vacant_dest
            && verify_dir_entry_matches_dev_ino_and_sha_inner(
                dir_fd.as_raw_fd(),
                &target_c,
                expected_dest_dev_ino,
                Some(expected_dest_sha),
                MAX_DRY_MASTER_BYTES,
                true,
                true,
                None,
            )? != DirEntryOwnership::Matches
        {
            return preserve_swap_conflict();
        }
        if !swap_still_matches()? {
            bail!(
                "swap sibling {} changed concurrently during occupied-target verification for {}; refusing exchange and preserving both (R25/R26 §3.4 / R28 P1-01)",
                swap_path.display(),
                dest.display()
            );
        }

        // Occupied destination: prefer single-syscall atomic exchange, falling back cleanly on
        // unsupported filesystems (`ENOTSUP` / `ENOSYS` / `EINVAL` / `EOPNOTSUPP`).
        let exchange_res = if allow_exchange {
            atomic_exchange_in_dir_fd(dir_fd.as_raw_fd(), &swap_c, &target_c)
        } else {
            Err(std::io::Error::from_raw_os_error(libc::ENOTSUP))
        };

        match exchange_res {
            Ok(()) => {
                #[cfg(test)]
                TEST_AFTER_RECOVERY_EXCHANGE_BEFORE_STAT_HOOK.with(|cell| {
                    if let Some(cb) = cell.borrow_mut().as_mut() {
                        cb(swap_path);
                    }
                });
                // R32 P0-04 / R33 P0-02: Pin the exact `(dev, ino)` of the displaced object now at
                // `swap_c` strictly BEFORE verification!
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
                let displaced_swap_id: (u64, u64) =
                    (disp_sw_st.st_dev as u64, disp_sw_st.st_ino as u64);
                // R33 P0-02: If `expected_dest_dev_ino == Some(exp_d)` and `displaced_swap_id !=
                // exp_d`, an independent writer `X` arriving at `swap_c` right after exchange is
                // indistinguishable from a pre-exchange 4th writer `D` at `target_c`! NEVER
                // reverse-exchange `X` into `target_c` — fail closed preserving both!
                if let Some(exp_d) = expected_dest_dev_ino
                    && displaced_swap_id != exp_d
                {
                    let sync_note = match fsync_dir_fd_strict(dir_fd.as_raw_fd()) {
                        Ok(()) => String::new(),
                        Err(se) => format!("; AND directory fsync failed ({se})"),
                    };
                    bail!(
                        "post-recovery-exchange swap {} holds unverified inode {displaced_swap_id:?} != expected destination {exp_d:?} for {}; refusing unverified reverse exchange (preserving both; R33 P0-02){sync_note}",
                        swap_path.display(),
                        dest.display()
                    );
                }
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
                    Ok((cur_sw.st_dev as u64, cur_sw.st_ino as u64) == displaced_swap_id)
                };
                // R32 P0-02: Verify BOTH participants before any reverse exchange! If a subsequent
                // writer replaced live `target_c` (no longer `expected_swap_dev_ino`), NEVER
                // reverse-exchange over `target_c`!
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
                            "failed re-stating live destination {} before reverse exchange (R32 P0-02)",
                            dest.display()
                        ));
                    }
                    #[allow(clippy::unnecessary_cast)]
                    Ok((cur_t.st_dev as u64, cur_t.st_ino as u64) == expected_swap_dev_ino)
                };
                // R27 §3.1 & §3.2 / R28 P0-03: Persist durable exchange disposition STRICTLY AFTER
                // verifying the displaced file at `swap_c` and STRICTLY BEFORE `swap_c -> swap_c.iso`
                // vacates `swap_path`! If `swap_c` drifts or contends AFTER `gate_logged == true`,
                // NEVER reverse-exchange into live `target_c`!
                let gate_logged = std::cell::Cell::new(false);
                let pre_unlink_gate = || -> Result<bool> {
                    if !gate_logged.replace(true) {
                        record_disposition()?;
                    }
                    Ok(true)
                };
                // Verify & unlink `swap_c` under held-FD + exclusive-FD guard (`R10-02`)!
                match verify_and_unlink_regular_held_fd_inner(
                    dir_fd.as_raw_fd(),
                    &swap_c,
                    None,
                    pfx,
                    expected_dest_dev_ino,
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
                        return Ok(SwapBackOutcome::Restored);
                    }
                    VerifyUnlinkOutcome::AlreadyAbsent => {
                        if gate_logged.get() {
                            fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                            bail!(
                                "displaced file at {} disappeared after recovery disposition callback for {}; refusing silent completion (R28 P0-03)",
                                swap_path.display(),
                                dest.display()
                            );
                        }
                        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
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
                                    &swap_c,
                                    &target_c,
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
                atomic_exchange_in_dir_fd(dir_fd.as_raw_fd(), &swap_c, &target_c).with_context(
                    || {
                        format!(
                            "concurrent 4th writer raced recovery swap-back for {} and re-swap failed",
                            dest.display()
                        )
                    },
                )?;
                preserve_swap_conflict()
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                if !allow_vacant_dest {
                    return preserve_swap_conflict();
                }
                // R28 P0-01: Persist durable disposition STRICTLY BEFORE vacating `swap_c`, then
                // revalidate `swap_c`!
                record_disposition()?;
                if !swap_still_matches()? {
                    bail!(
                        "swap sibling {} changed concurrently before vacant-destination restore for {}; preserving both (R26 §3.4 / R28 P0-01)",
                        swap_path.display(),
                        dest.display()
                    );
                }
                atomic_rename_noreplace_in_dir_fd(dir_fd.as_raw_fd(), &swap_c, &target_c)
                    .with_context(|| {
                        format!(
                            "failed to restore unexpected displaced object {} into vacant {}",
                            swap_path.display(),
                            dest.display()
                        )
                    })?;
                fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                Ok(SwapBackOutcome::Restored)
            }
            Err(e) if is_unsupported_rename_err(&e) => {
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
                            return preserve_swap_conflict();
                        }
                        record_disposition()?;
                        if !swap_still_matches()? {
                            bail!(
                                "swap sibling {} changed concurrently before unsupported-FS vacant-destination restore for {}; preserving both (R26 §3.4 / R28 P0-01)",
                                swap_path.display(),
                                dest.display()
                            );
                        }
                        atomic_rename_noreplace_in_dir_fd(dir_fd.as_raw_fd(), &swap_c, &target_c)?;
                        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                        return Ok(SwapBackOutcome::Restored);
                    }
                    return Err(err.into());
                }
                #[allow(clippy::unnecessary_cast)]
                let live_dest_id = (cur_t_st.st_dev as u64, cur_t_st.st_ino as u64);
                let det_exp_id = expected_dest_dev_ino.unwrap_or(live_dest_id);
                if verify_dir_entry_matches_dev_ino_and_sha_inner(
                    dir_fd.as_raw_fd(),
                    &target_c,
                    Some(det_exp_id),
                    Some(expected_dest_sha),
                    MAX_DRY_MASTER_BYTES,
                    true,
                    true,
                    None,
                )? != DirEntryOwnership::Matches
                {
                    return preserve_swap_conflict();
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
                    let wal_res = secondary_detach_wal(
                        &rm_path,
                        det_exp_id,
                        QuarantineDetachPhase::DetachFailed,
                    );
                    if st_err.raw_os_error() == Some(libc::ENOENT) {
                        wal_res?;
                        if !allow_vacant_dest {
                            return preserve_swap_conflict();
                        }
                        record_disposition()?;
                        if !swap_still_matches()? {
                            bail!(
                                "swap sibling {} changed concurrently after secondary-detach pre-check before vacant-destination restore for {}; preserving both (R26 §3.4 / R28 P0-01)",
                                swap_path.display(),
                                dest.display()
                            );
                        }
                        atomic_rename_noreplace_in_dir_fd(dir_fd.as_raw_fd(), &swap_c, &target_c)?;
                        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                        return Ok(SwapBackOutcome::Restored);
                    }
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
                    secondary_detach_wal(
                        &rm_path,
                        det_exp_id,
                        QuarantineDetachPhase::DetachFailed,
                    )?;
                    return preserve_swap_conflict();
                }
                let rm_c = CString::new(rm_name.as_bytes())?;
                if let Err(rename_err) =
                    atomic_rename_noreplace_in_dir_fd_outcome(dir_fd.as_raw_fd(), &target_c, &rm_c)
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
                                    return preserve_swap_conflict();
                                }
                                record_disposition()?;
                                if !swap_still_matches()? {
                                    bail!(
                                        "swap sibling {} changed concurrently after secondary-detach callback before vacant-destination restore for {}; preserving both (R26 §3.4 / R28 P0-01)",
                                        swap_path.display(),
                                        dest.display()
                                    );
                                }
                                atomic_rename_noreplace_in_dir_fd(
                                    dir_fd.as_raw_fd(),
                                    &swap_c,
                                    &target_c,
                                )?;
                                fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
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
                let restore_rm_by_id = || -> std::result::Result<(), String> {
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
                    atomic_rename_noreplace_in_dir_fd(dir_fd.as_raw_fd(), &rm_c, &target_c)
                        .map_err(|re| format!("{re}"))
                };
                // Helper preserving BOTH detached-target restoration error AND parent sync error
                // (`R28` P1-01 / `R29` P1-B / `R31` P0-C / `R32` P0-03): ALWAYS fsyncs `dir_fd`
                // strictly BEFORE recording terminal `Disposed`!
                let restore_detached_and_bail = |reason: String,
                                                 detach_logged: bool,
                                                 wal_cb: &mut F|
                 -> Result<SwapBackOutcome> {
                    let restore_res = restore_rm_by_id();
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
                        &mut secondary_detach_wal,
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
                            &mut secondary_detach_wal,
                        );
                    }
                };
                if !detached_is_ours {
                    // 4th writer raced between pre-check and detach: put pinned 4th writer back!
                    // R32 P0-03 / P1-03: ALWAYS fsync `dir_fd` strictly BEFORE recording `Disposed`,
                    // and NEVER discard `disp_res`!
                    let restore_res = restore_rm_by_id();
                    let sync_res = fsync_dir_fd_strict(dir_fd.as_raw_fd());
                    let disp_res = if restore_res.is_ok() && sync_res.is_ok() {
                        secondary_detach_wal(&rm_path, det_exp_id, QuarantineDetachPhase::Disposed)
                    } else {
                        Ok(())
                    };
                    match (restore_res, sync_res, disp_res) {
                        (Ok(()), Ok(()), Ok(())) => return preserve_swap_conflict(),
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
                        &mut secondary_detach_wal,
                    );
                }
                match swap_still_matches() {
                    Ok(true) => {}
                    Ok(false) => {
                        return restore_detached_and_bail(
                            format!(
                                "swap sibling {} changed concurrently before unsupported-FS fallback publication for {}",
                                swap_path.display(),
                                dest.display()
                            ),
                            true,
                            &mut secondary_detach_wal,
                        );
                    }
                    Err(ve) => {
                        return restore_detached_and_bail(
                            format!(
                                "failed revalidating swap sibling {} before unsupported-FS fallback publication for {}: {ve:#}",
                                swap_path.display(),
                                dest.display()
                            ),
                            true,
                            &mut secondary_detach_wal,
                        );
                    }
                }
                match atomic_rename_noreplace_in_dir_fd(dir_fd.as_raw_fd(), &swap_c, &target_c) {
                    Ok(()) => {
                        // R26 §3.4 / R28 P1-01 / R29 P1-A: Confirm `target_c` actually holds
                        // expected restored inode + two-pass confirmed content (when known!)
                        // STRICTLY BEFORE retiring detached `rm_c`!
                        let target_received_swap = if let Some(exp_swap_sha) = effective_swap_sha {
                            verify_dir_entry_matches_dev_ino_and_sha_inner(
                                dir_fd.as_raw_fd(),
                                &target_c,
                                Some(expected_swap_dev_ino),
                                Some(exp_swap_sha),
                                MAX_DRY_MASTER_BYTES,
                                false,
                                true,
                                None,
                            )? == DirEntryOwnership::Matches
                        } else {
                            let mut pub_t_st: libc::stat = unsafe { std::mem::zeroed() };
                            #[allow(clippy::unnecessary_cast)]
                            let ok = unsafe {
                                libc::fstatat(
                                    dir_fd.as_raw_fd(),
                                    target_c.as_ptr(),
                                    &mut pub_t_st,
                                    libc::AT_SYMLINK_NOFOLLOW,
                                )
                            } == 0
                                && (pub_t_st.st_mode & libc::S_IFMT) == libc::S_IFREG
                                && (pub_t_st.st_dev as u64, pub_t_st.st_ino as u64)
                                    == expected_swap_dev_ino;
                            ok
                        };
                        if !target_received_swap {
                            fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                            bail!(
                                "destination {} did not hold expected restored content after unsupported-FS fallback publish; preserving detached file at {} (R26 §3.4 / R28 P1-01)",
                                dest.display(),
                                rm_path.display()
                            );
                        }
                        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                        if let Some(cb) = after_fallback_publish_hook {
                            cb(&rm_path);
                        }
                        // R10-02 / R33 P0-04: Re-verify & unlink `rm_c` under held-FD guard AFTER
                        // the intervening `swap_c -> target_c` publication, emitting `PreUnlink`
                        // strictly before `unlinkat` destroys the inode!
                        let sec_unlink_res = {
                            let sec_pre_unlink_logged = std::cell::Cell::new(false);
                            let sec_wal_cell = std::cell::RefCell::new(&mut secondary_detach_wal);
                            let sec_pre_unlink_gate = || -> Result<bool> {
                                if !sec_pre_unlink_logged.replace(true) {
                                    (sec_wal_cell.borrow_mut())(
                                        &rm_path,
                                        det_exp_id,
                                        QuarantineDetachPhase::PreUnlink {
                                            detached_dev_ino: detached_rm_id,
                                        },
                                    )?;
                                }
                                Ok(true)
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
                                let keep_name =
                                    format!(".{pfx}.recovered-conflict-{preserve_tag}-rm");
                                let keep_path = parent.join(&keep_name);
                                let keep_c = CString::new(keep_name.as_bytes())?;
                                preserve_conflict_noreplace_in_dir_fd_with_disposition(
                                    dir_fd.as_raw_fd(),
                                    &rm_c,
                                    &keep_c,
                                    &rm_path,
                                    &keep_path,
                                    Some(detached_rm_id),
                                    || Ok(()),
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
                        &mut secondary_detach_wal,
                    ),
                }
            }
            Err(e) => Err(e).with_context(|| {
                format!(
                    "atomic recovery swap-back failed for {} <-> {} (preserving both)",
                    dest.display(),
                    swap_path.display()
                )
            }),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (
            dest,
            swap_path,
            expected_dest_dev_ino,
            expected_dest_sha,
            expected_swap_dev_ino,
            expected_swap_sha,
            restore_mode,
            preserve_tag,
            allow_exchange,
            allow_vacant_dest,
            secondary_detach_wal,
            before_verified_displaced_unlink,
            after_fallback_publish_hook,
            target_recheck_errno,
        );
        Ok(SwapBackOutcome::Restored)
    }
}

/// Preserve an unexpected displaced object non-replacing under a `.recovered-conflict-*` name
/// inside the same verified directory (`R7-P0-01` & `R10-09`, `R29` P0-A/P1-C). Never unlinks or
/// overwrites an unexpected file; binds `before_retire` to `expected_dev_ino` (when provided) and
/// revalidates identity after the durable callback!
pub(crate) fn preserve_unexpected_displaced_noreplace_with_disposition<F>(
    dest: &Path,
    swap_path: &Path,
    preserve_tag: &str,
    expected_dev_ino: Option<(u64, u64)>,
    mut before_retire: F,
) -> Result<PathBuf>
where
    F: FnMut() -> Result<()>,
{
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = dest
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid dest filename {}", dest.display()))?;
    let pfx = short_sibling_prefix(fname);
    let keep_name = format!(".{pfx}.recovered-conflict-{preserve_tag}");
    let keep_path = parent.join(&keep_name);
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::AsRawFd;
        let sname = swap_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow!("invalid swap filename {}", swap_path.display()))?;
        let dir_fd = open_dir_fd_contained(parent, None, false)?;
        let swap_c = CString::new(sname.as_bytes())?;
        let keep_c = CString::new(keep_name.as_bytes())?;
        preserve_conflict_noreplace_in_dir_fd_with_disposition(
            dir_fd.as_raw_fd(),
            &swap_c,
            &keep_c,
            swap_path,
            &keep_path,
            expected_dev_ino,
            &mut before_retire,
        )?;
        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
        Ok(keep_path)
    }
    #[cfg(not(unix))]
    {
        let _ = expected_dev_ino;
        // R26/R27 §4 / R28 P1-07 / R29 P0-A/P1-C: Non-replacing conflict preservation + guarded
        // alias retirement on non-Unix! Capture stable `(sha, meta)` of `swap_path`, link
        // non-replacing to `keep_path`, fsync parent, persist durable disposition (`before_retire`),
        // re-verify BOTH stable hashes, AND run a final O(1) bracketed metadata recheck ending
        // with `keep_path` immediately before removing `swap_path`!
        let (orig_sha, _, orig_meta) =
            stat_and_hash_regular_file_stable_with_meta_no_follow(swap_path, MAX_DRY_MASTER_BYTES)?;
        let Some(verified_meta) = orig_meta else {
            bail!(
                "cannot establish non-Unix metadata for {}; refusing unguarded conflict preservation (R29 P1-C)",
                swap_path.display()
            );
        };
        match fs::hard_link(swap_path, &keep_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let (keep_sha, _, keep_meta) =
                    stat_and_hash_regular_file_stable_with_meta_no_follow(
                        &keep_path,
                        MAX_DRY_MASTER_BYTES,
                    )?;
                if !keep_sha.eq_ignore_ascii_case(&orig_sha) || keep_meta != orig_meta {
                    return Err(e).with_context(|| {
                        format!(
                            "failed to preserve unexpected displaced object {} non-replacing at {} (existing conflict file differs; R27 §4 / R28 P1-07)",
                            swap_path.display(),
                            keep_path.display()
                        )
                    });
                }
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "failed to preserve unexpected displaced object {} non-replacing at {}",
                        swap_path.display(),
                        keep_path.display()
                    )
                });
            }
        }
        fsync_dir_strict(parent)?;
        before_retire()?;
        verify_conflict_pair_content_and_metadata_for_retire(
            swap_path,
            &keep_path,
            &orig_sha,
            verified_meta,
        )?;
        fs::remove_file(swap_path).with_context(|| {
            format!(
                "failed to remove original swap alias {} after linking {}",
                swap_path.display(),
                keep_path.display()
            )
        })?;
        fsync_dir_strict(parent)?;
        Ok(keep_path)
    }
}

#[cfg(all(test, unix))]
pub(crate) fn preserve_unexpected_displaced_noreplace(
    dest: &Path,
    swap_path: &Path,
    preserve_tag: &str,
) -> Result<PathBuf> {
    preserve_unexpected_displaced_noreplace_with_disposition(
        dest,
        swap_path,
        preserve_tag,
        None,
        || Ok(()),
    )
}

/// Remove a file or symlink strictly via descriptor-relative `unlinkat` inside a verified
/// `O_NOFOLLOW` parent directory FD (P0-06 & P0-08). Returns `Ok(true)` if removed, `Ok(false)`
/// if already absent (`ENOENT`).
pub fn unlink_in_dir_fd(path: &Path) -> Result<bool> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid filename for unlink {}", path.display()))?;

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::AsRawFd;
        let dir_fd = match open_dir_fd_contained(parent, None, false) {
            Ok(fd) => fd,
            Err(e) if is_anyhow_enoent(&e) => return Ok(false),
            Err(e) => return Err(e),
        };
        let leaf_c = CString::new(fname.as_bytes())?;
        let rc = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), leaf_c.as_ptr(), 0) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(false);
            }
            return Err(err).with_context(|| format!("failed to unlink {}", path.display()));
        }
        fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
        Ok(true)
    }

    #[cfg(not(unix))]
    {
        let _ = fname;
        match fs::remove_file(path) {
            Ok(()) => {
                fsync_dir_strict(parent)?;
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}

/// Remove a regular file ONLY after proving ownership (`expected_dev_ino` when present,
/// `expected_sha256`, `st_nlink == 1`, and held-FD + exclusive-FD verification — `R18`/`R20`
/// Blockers #1, #2, #3), preserving any independently replaced file at `path` untouched!
#[cfg(all(test, unix))]
pub(crate) fn unlink_regular_if_owned_held_fd(
    path: &Path,
    expected_dev_ino: Option<(u64, u64)>,
    expected_sha256: &str,
) -> Result<VerifiedUnlinkStatus> {
    unlink_regular_if_owned_held_fd_gated(path, expected_dev_ino, expected_sha256, None)
}

/// Variant of [`unlink_regular_if_owned_held_fd`] accepting a `pre_commit_gate` invoked AFTER
/// all expensive streamed hashes and BEFORE destructive isolation/unlink (`R20` Blocker #1).
pub(crate) fn unlink_regular_if_owned_held_fd_gated(
    path: &Path,
    expected_dev_ino: Option<(u64, u64)>,
    expected_sha256: &str,
    pre_commit_gate: Option<&dyn Fn() -> Result<bool>>,
) -> Result<VerifiedUnlinkStatus> {
    unlink_regular_if_owned_held_fd_with_hooks(
        path,
        expected_dev_ino,
        expected_sha256,
        pre_commit_gate,
        None,
        None,
    )
}

/// Internal hookable variant used by both production retirement and `R20` regression controls
/// (`pass1_hook` / `post_iso_hash_hook` simulate destination mutation during backup hashing).
pub(crate) fn unlink_regular_if_owned_held_fd_with_hooks(
    path: &Path,
    expected_dev_ino: Option<(u64, u64)>,
    expected_sha256: &str,
    pre_commit_gate: Option<&dyn Fn() -> Result<bool>>,
    pass1_hook: Option<&dyn Fn()>,
    post_iso_hash_hook: Option<&dyn Fn()>,
) -> Result<VerifiedUnlinkStatus> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::AsRawFd;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow!("invalid filename for verified unlink {}", path.display()))?;
        let dir_fd = match open_dir_fd_contained(parent, None, false) {
            Ok(fd) => fd,
            Err(e) if is_anyhow_enoent(&e) => return Ok(VerifiedUnlinkStatus::AlreadyAbsent),
            Err(e) => return Err(e),
        };
        let leaf_c = CString::new(fname.as_bytes())?;
        let pfx = short_sibling_prefix(fname);
        match verify_and_unlink_regular_held_fd_inner(
            dir_fd.as_raw_fd(),
            &leaf_c,
            None,
            pfx,
            expected_dev_ino,
            None,
            expected_sha256,
            MAX_DRY_MASTER_BYTES,
            1,
            VerifyUnlinkHooks {
                pass1_hook,
                post_iso_hash_hook,
                pre_commit_gate,
                ..Default::default()
            },
        )? {
            VerifyUnlinkOutcome::Unlinked => {
                fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
                // R21/R22 §2.3: Confirm BOTH:
                // (a) `leaf_c` is genuinely absent (`ENOENT`) inside `dir_fd`, AND
                // (b) the live parent pathname `parent` STILL resolves to the exact same directory
                //     `(st_dev, st_ino)` as `dir_fd` (and `leaf_c` is absent there too!), closing
                //     parent-directory swap races during verified retirement!
                let mut orig_dir_st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(dir_fd.as_raw_fd(), &mut orig_dir_st) } != 0 {
                    return Err(std::io::Error::last_os_error()).with_context(|| {
                        format!(
                            "failed to fstat parent directory {} after verified retirement",
                            parent.display()
                        )
                    });
                }
                let mut live_st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(
                        dir_fd.as_raw_fd(),
                        leaf_c.as_ptr(),
                        &mut live_st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } == 0
                {
                    bail!(
                        "replacement entry appeared at {} during verified retirement; refusing to report clean removal (R21 §2.3)",
                        path.display()
                    );
                } else {
                    let st_err = std::io::Error::last_os_error();
                    if st_err.raw_os_error() != Some(libc::ENOENT) {
                        return Err(st_err).with_context(|| {
                            format!(
                                "failed to confirm live pathname absence for {} after verified retirement",
                                path.display()
                            )
                        });
                    }
                }
                let fresh_dir_fd = open_dir_fd_contained(parent, None, false).with_context(|| {
                    format!(
                        "parent directory {} became unreachable during verified retirement of {} (R22 §2.3)",
                        parent.display(),
                        path.display()
                    )
                })?;
                let mut fresh_dir_st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(fresh_dir_fd.as_raw_fd(), &mut fresh_dir_st) } != 0 {
                    return Err(std::io::Error::last_os_error()).with_context(|| {
                        format!(
                            "failed to fstat re-opened parent directory {} after verified retirement",
                            parent.display()
                        )
                    });
                }
                if fresh_dir_st.st_dev != orig_dir_st.st_dev
                    || fresh_dir_st.st_ino != orig_dir_st.st_ino
                {
                    bail!(
                        "parent directory {} was replaced concurrently during verified retirement of {}; refusing to report clean removal (R22 §2.3)",
                        parent.display(),
                        path.display()
                    );
                }
                if unsafe {
                    libc::fstatat(
                        fresh_dir_fd.as_raw_fd(),
                        leaf_c.as_ptr(),
                        &mut live_st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } == 0
                {
                    bail!(
                        "replacement entry appeared at {} in re-opened parent during verified retirement; refusing to report clean removal (R22 §2.3)",
                        path.display()
                    );
                } else {
                    let st_err = std::io::Error::last_os_error();
                    if st_err.raw_os_error() != Some(libc::ENOENT) {
                        return Err(st_err).with_context(|| {
                            format!(
                                "failed to confirm live pathname absence for {} in re-opened parent",
                                path.display()
                            )
                        });
                    }
                }
                Ok(VerifiedUnlinkStatus::Unlinked)
            }
            VerifyUnlinkOutcome::AlreadyAbsent => Ok(VerifiedUnlinkStatus::AlreadyAbsent),
            VerifyUnlinkOutcome::DifferentInode => Ok(VerifiedUnlinkStatus::DifferentInode),
            VerifyUnlinkOutcome::MismatchBeforeUnlink => {
                Ok(VerifiedUnlinkStatus::OwnershipMismatch)
            }
            VerifyUnlinkOutcome::AbortedByGate => Ok(VerifiedUnlinkStatus::AbortedByGate),
            VerifyUnlinkOutcome::BusyRetryable(reason) => {
                bail!(
                    "retryable contention during verified unlink of {}: {reason}",
                    path.display()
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
                    "concurrent edit detected during verified unlink of {}; rescued to {rescued_name}{lease_note} (R33 P1-03)",
                    path.display()
                );
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (pass1_hook, post_iso_hash_hook);
        if expected_dev_ino.is_some() {
            // Non-Unix cannot prove inode identity or single-link ownership when a specific Unix
            // `(dev, ino)` was requested; fail closed rather than silently discarding identity.
            return Ok(VerifiedUnlinkStatus::OwnershipMismatch);
        }
        let check_current = || -> Result<
            std::result::Result<(u64, Option<std::time::SystemTime>), VerifiedUnlinkStatus>,
        > {
            let meta = match fs::symlink_metadata(path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(Err(VerifiedUnlinkStatus::AlreadyAbsent));
                }
                Err(e) => return Err(e.into()),
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Ok(Err(VerifiedUnlinkStatus::OwnershipMismatch));
            }
            let bytes = read_regular_bounded_no_follow(path, MAX_DRY_MASTER_BYTES)?;
            if !sha256::hex_bytes(&bytes).eq_ignore_ascii_case(expected_sha256) {
                return Ok(Err(VerifiedUnlinkStatus::OwnershipMismatch));
            }
            Ok(Ok((meta.len(), meta.modified().ok())))
        };
        let before_fp = match check_current()? {
            Ok(fp) => fp,
            Err(status) => return Ok(status),
        };
        if let Some(gate) = pre_commit_gate
            && !gate()?
        {
            return Ok(VerifiedUnlinkStatus::AbortedByGate);
        }
        // R21 §4: Re-verify non-symlink regular file, size/mtime stability, AND exact SHA-256
        // IMMEDIATELY after the pre-commit gate before removing `path`!
        let after_fp = match check_current()? {
            Ok(fp) => fp,
            Err(status) => return Ok(status),
        };
        if after_fp != before_fp {
            return Ok(VerifiedUnlinkStatus::OwnershipMismatch);
        }
        if unlink_in_dir_fd(path)? {
            match fs::symlink_metadata(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    Ok(VerifiedUnlinkStatus::Unlinked)
                }
                Err(e) => Err(e.into()),
                Ok(_) => bail!(
                    "replacement entry appeared at {} during verified retirement; refusing to report clean removal (R21 §2.3)",
                    path.display()
                ),
            }
        } else {
            Ok(VerifiedUnlinkStatus::AlreadyAbsent)
        }
    }
}

/// Atomically create a symlink inside a verified `O_NOFOLLOW` parent directory FD via
/// Unix `symlinkat` (refusing to overwrite any existing entry — P0-06 & P0-08).
#[cfg(unix)]
pub fn symlink_in_dir_fd(target: &Path, link_path: &Path) -> Result<bool> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::AsRawFd;

    let parent = link_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = link_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid symlink filename {}", link_path.display()))?;

    let dir_fd = open_dir_fd_contained(parent, Some(0o700), false)?;
    let target_c = CString::new(target.as_os_str().as_bytes())?;
    let leaf_c = CString::new(fname.as_bytes())?;

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let stat_rc = unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            leaf_c.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if stat_rc == 0 {
        return Ok(false);
    }

    let rc = unsafe { libc::symlinkat(target_c.as_ptr(), dir_fd.as_raw_fd(), leaf_c.as_ptr()) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EEXIST) {
            return Ok(false);
        }
        return Err(err).with_context(|| {
            format!(
                "failed to create skill symlink {} -> {}",
                link_path.display(),
                target.display()
            )
        });
    }
    fsync_dir_fd_strict(dir_fd.as_raw_fd())?;
    Ok(true)
}

// ---------------------------------------------------------------------------
// Manifest validation
// ---------------------------------------------------------------------------

pub fn validate_manifest(manifest: &BrainManifest) -> Result<()> {
    if manifest.schema != BRAIN_MANIFEST_SCHEMA {
        bail!(
            "unsupported .cbrain manifest schema `{}` (expected `{}`)",
            manifest.schema,
            BRAIN_MANIFEST_SCHEMA
        );
    }
    if manifest.pack_id.trim().is_empty() || manifest.origin_id.trim().is_empty() {
        bail!("manifest missing pack_id or origin_id");
    }
    if chrono::DateTime::parse_from_rfc3339(&manifest.created_at).is_err() {
        bail!(
            "manifest created_at `{}` is not a valid RFC3339 timestamp (P1-06)",
            manifest.created_at
        );
    }
    if manifest.members.len() > MAX_MEMBERS {
        bail!(
            "manifest declares {} members (limit {})",
            manifest.members.len(),
            MAX_MEMBERS
        );
    }

    let mut seen_ids = HashSet::with_capacity(manifest.members.len());
    let mut total_bytes: u64 = 0;

    for m in &manifest.members {
        if m.artifact_id.trim().is_empty() {
            bail!("manifest member has empty artifact_id");
        }
        if !seen_ids.insert(m.artifact_id.as_str()) {
            bail!("duplicate artifact_id `{}` in manifest", m.artifact_id);
        }
        // Closed MemberKind tier enforcement — archive cannot lie about tier!
        let canonical = m.kind.canonical_tier();
        if m.tier != canonical {
            bail!(
                "tier spoofing detected for `{}`: kind `{:?}` requires tier `{:?}`, archive claimed `{:?}`",
                m.artifact_id,
                m.kind,
                canonical,
                m.tier
            );
        }
        validate_logical_path(&m.logical_path).with_context(|| {
            format!(
                "invalid logical_path `{}` on member `{}`",
                m.logical_path, m.artifact_id
            )
        })?;
        validate_kind_logical_path(m.kind, &m.logical_path).with_context(|| {
            format!(
                "logical_path `{}` violates constraints for kind `{:?}` on member `{}`",
                m.logical_path, m.kind, m.artifact_id
            )
        })?;
        if !is_hex_sha256(&m.revision_sha256) {
            bail!(
                "invalid revision_sha256 `{}` on member `{}`",
                m.revision_sha256,
                m.artifact_id
            );
        }
        let max_for_kind = m.kind.max_bytes();
        if m.plaintext_bytes > max_for_kind {
            bail!(
                "member `{}` size {} exceeds per-kind limit {}",
                m.artifact_id,
                m.plaintext_bytes,
                max_for_kind
            );
        }
        if manifest.mode == PackMode::WithoutSnapshots
            && m.kind == MemberKind::ConstantDryMaster
            && m.disposition == MemberDisposition::Included
        {
            bail!(
                "contradictory lightweight archive (`mode: without_snapshots`) includes Dry Master member `{}` (R15 Blocker #7)",
                m.artifact_id
            );
        }
        if m.disposition == MemberDisposition::RequiresBase
            && (manifest.mode != PackMode::Delta
                || manifest.base_receipt_sha256.is_none()
                || manifest
                    .target_destination_id
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty()))
        {
            bail!(
                "manifest member `{}` uses `requires_base` outside a destination-bound Delta pack (P1-07)",
                m.artifact_id
            );
        }
        if m.disposition == MemberDisposition::Included {
            total_bytes = total_bytes
                .checked_add(m.plaintext_bytes)
                .ok_or_else(|| anyhow!("total expanded bytes overflow"))?;
            if total_bytes > MAX_TOTAL_EXPANDED_BYTES {
                bail!(
                    "manifest total expanded payload {} exceeds limit {}",
                    total_bytes,
                    MAX_TOTAL_EXPANDED_BYTES
                );
            }
        }
    }

    for link in &manifest.skill_links {
        validate_single_component(&link.link_name)
            .with_context(|| format!("invalid skill link name `{}`", link.link_name))?;
        if let Some(ref rel) = link.target_relative_path {
            validate_logical_path(rel).with_context(|| {
                format!(
                    "invalid skill link target_relative_path `{rel}` on `{}`",
                    link.link_name
                )
            })?;
        }
    }

    Ok(())
}

pub fn is_hex_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Enforce closed per-`MemberKind` destination constraints so an archive member
/// cannot address arbitrary paths outside its kind's strict namespace (P0-06).
pub fn validate_kind_logical_path(kind: MemberKind, rel: &str) -> Result<()> {
    let parts = validate_logical_path(rel)?;
    match kind {
        MemberKind::ClaudeGlobalConfig if rel != ".claude.json" => {
            bail!("ClaudeGlobalConfig must have logical_path `.claude.json`");
        }
        MemberKind::ClaudeSettings | MemberKind::GeminiSettings if rel != "settings.json" => {
            bail!("{kind:?} must have logical_path `settings.json`");
        }
        MemberKind::ClaudeRepoSettingsLocal if rel != "settings.local.json" => {
            bail!("ClaudeRepoSettingsLocal must have logical_path `settings.local.json`");
        }
        MemberKind::CodexConfigToml if rel != "config.toml" => {
            bail!("CodexConfigToml must have logical_path `config.toml`");
        }
        MemberKind::OpenCodeConfig if rel != "opencode.json" => {
            bail!("OpenCodeConfig must have logical_path `opencode.json`");
        }
        MemberKind::ConstantPolicyJson if rel != "policy.json" => {
            bail!("ConstantPolicyJson must have logical_path `policy.json`");
        }
        MemberKind::ConstantTrailLedger if rel != "trail.jsonl" => {
            bail!("ConstantTrailLedger must have logical_path `trail.jsonl`");
        }
        MemberKind::ConstantEngramsLedger if rel != "engrams.jsonl" => {
            bail!("ConstantEngramsLedger must have logical_path `engrams.jsonl`");
        }
        MemberKind::ConstantTombstonesLedger if rel != "tombstones.jsonl" => {
            bail!("ConstantTombstonesLedger must have logical_path `tombstones.jsonl`");
        }
        MemberKind::ClaudeGlobalInstructions if rel != "CLAUDE.md" => {
            bail!("ClaudeGlobalInstructions must have logical_path `CLAUDE.md`");
        }
        MemberKind::CodexGlobalInstructions | MemberKind::OpenCodeGlobalInstructions
            if rel != "AGENTS.md" =>
        {
            bail!("{kind:?} must have logical_path `AGENTS.md`");
        }
        MemberKind::CodexGlobalInstructionsOverride if rel != "AGENTS.override.md" => {
            bail!("CodexGlobalInstructionsOverride must have logical_path `AGENTS.override.md`");
        }
        MemberKind::GeminiGlobalInstructions if rel != "GEMINI.md" => {
            bail!("GeminiGlobalInstructions must have logical_path `GEMINI.md`");
        }
        MemberKind::AntigravityGlobalRules if rel != "global_rules.md" => {
            bail!("AntigravityGlobalRules must have logical_path `global_rules.md`");
        }
        MemberKind::ClaudeCommandOrAgent => {
            if !matches!(
                parts.first().map(String::as_str),
                Some("commands" | "agents")
            ) || parts.len() < 2
            {
                bail!("ClaudeCommandOrAgent must stay inside `commands/` or `agents/`");
            }
        }
        MemberKind::ClaudeGlobalMemory | MemberKind::ClaudeProjectMemory => {
            if !rel.ends_with(".md") {
                bail!("{kind:?} must be a Markdown `.md` file");
            }
        }
        MemberKind::CodexMemoryV1 | MemberKind::CodexMemoryV2 => {
            if !crate::brain::pack::is_allowlisted_codex_memory_path(rel) {
                bail!("{kind:?} path `{rel}` is outside the Codex memory allowlist");
            }
        }
        MemberKind::CodexRuleStarlark => {
            if !rel.ends_with(".rules") {
                bail!("CodexRuleStarlark must end with `.rules`");
            }
        }
        MemberKind::ConstantDryMaster => {
            if parts.len() != 2 || !parts[1].ends_with(".json") {
                bail!("ConstantDryMaster must be `<conversation>/<chapter>.json`");
            }
        }
        _ => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Streaming Writer (Encrypted .cbrain creation)
// ---------------------------------------------------------------------------

/// Payload source for one `Included` archive member.
pub enum MemberPayloadSource {
    /// Pre-sanitized portable bytes held in memory (configs, markdown, ledgers).
    Bytes(Vec<u8>),
    /// Immutable file streamed directly from disk with bounded no-follow read
    /// (large Dry Masters — avoids loading multi-GiB files into RAM).
    FilePath(PathBuf),
}

struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256Hasher,
    written: u64,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256Hasher::new(),
            written: 0,
        }
    }

    fn finish(self) -> (W, String, u64) {
        (self.inner, self.hasher.finalize(), self.written)
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub struct WrittenArchiveSummary {
    pub archive_path: PathBuf,
    pub archive_sha256: String,
    pub manifest_sha256: String,
    pub ciphertext_bytes: u64,
}

/// Stream a `BrainManifest` and its `Included` payloads into a new encrypted
/// `.cbrain` file beside `out_path`, verifying every streamed digest and
/// publishing atomically (no-replace unless `force == true`).
pub fn write_encrypted_archive(
    out_path: &Path,
    manifest: &BrainManifest,
    payloads: &BTreeMap<String, MemberPayloadSource>,
    target: &EncryptTarget,
    force: bool,
) -> Result<WrittenArchiveSummary> {
    write_encrypted_archive_checked(out_path, manifest, payloads, target, force, || Ok(()))
}

/// Same as [`write_encrypted_archive`], but runs `pre_publish_check` AFTER the
/// temp archive is encrypted & fsynced and BEFORE publishing/replacing `out_path`
/// so a failed stability check NEVER destroys an existing archive even with `--force` (P1-01).
pub fn write_encrypted_archive_checked<F>(
    out_path: &Path,
    manifest: &BrainManifest,
    payloads: &BTreeMap<String, MemberPayloadSource>,
    target: &EncryptTarget,
    force: bool,
    pre_publish_check: F,
) -> Result<WrittenArchiveSummary>
where
    F: FnOnce() -> Result<()>,
{
    validate_manifest(manifest)?;
    if !force && out_path.exists() {
        bail!(
            "destination archive already exists at {} (pass --force to overwrite)",
            out_path.display()
        );
    }

    let manifest_bytes = serde_json::to_vec(manifest)?;
    if manifest_bytes.len() > MAX_MANIFEST_BYTES {
        bail!(
            "serialized manifest {} bytes exceeds limit {} bytes",
            manifest_bytes.len(),
            MAX_MANIFEST_BYTES
        );
    }
    let manifest_sha256 = sha256::hex_bytes(&manifest_bytes);

    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    #[cfg(unix)]
    let out_fname = out_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid archive filename {}", out_path.display()))?;
    let tmp_name = format!(".cbrain.tmp-{}", Uuid::new_v4());
    let tmp_path = parent.join(&tmp_name);

    #[cfg(unix)]
    let out_dir_fd = {
        use std::ffi::CString;
        use std::os::unix::io::AsRawFd;
        let fd = open_dir_fd_contained(parent, Some(0o700), false)?;
        // Never overwrite an existing symlink at the archive destination (P1-01 & P0-06)!
        let target_c = CString::new(out_fname.as_bytes())?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let stat_rc = unsafe {
            libc::fstatat(
                fd.as_raw_fd(),
                target_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if stat_rc == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
            bail!(
                "refusing to write archive over symlink {}",
                out_path.display()
            );
        }
        fd
    };
    #[cfg(not(unix))]
    fs::create_dir_all(parent)
        .with_context(|| format!("failed to create output directory {}", parent.display()))?;

    #[cfg(unix)]
    let mut created_tmp_id: Option<(u64, u64)> = None;
    let result = (|| -> Result<(String, u64)> {
        let file = {
            #[cfg(unix)]
            {
                use std::ffi::CString;
                use std::os::unix::fs::MetadataExt;
                use std::os::unix::io::{AsRawFd, FromRawFd};
                let tmp_c = CString::new(tmp_name.as_bytes())?;
                let raw_fd = unsafe {
                    libc::openat(
                        out_dir_fd.as_raw_fd(),
                        tmp_c.as_ptr(),
                        libc::O_WRONLY
                            | libc::O_CREAT
                            | libc::O_EXCL
                            | libc::O_NOFOLLOW
                            | libc::O_CLOEXEC,
                        0o600 as libc::c_uint,
                    )
                };
                if raw_fd < 0 {
                    return Err(std::io::Error::last_os_error()).with_context(|| {
                        format!("failed to create temp archive {}", tmp_path.display())
                    });
                }
                let f = unsafe { File::from_raw_fd(raw_fd) };
                let m = f.metadata().with_context(|| {
                    format!(
                        "failed to fstat created temp archive {}",
                        tmp_path.display()
                    )
                })?;
                created_tmp_id = Some((m.dev(), m.ino()));
                f
            }
            #[cfg(not(unix))]
            {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp_path)
                    .with_context(|| {
                        format!("failed to create temp archive {}", tmp_path.display())
                    })?
            }
        };
        let hashing = HashingWriter::new(file);

        let encryptor = build_encryptor(target)?;
        let mut age_writer = encryptor
            .wrap_output(hashing)
            .map_err(|e| anyhow!("age encryption setup failed: {e}"))?;

        // 1. Header + embedded authenticated manifest.
        age_writer.write_all(CBRAIN_MAGIC)?;
        age_writer.write_all(&CBRAIN_FORMAT_VERSION.to_be_bytes())?;
        age_writer.write_all(&(manifest_bytes.len() as u32).to_be_bytes())?;
        age_writer.write_all(&manifest_bytes)?;

        // 2. Single Zstandard frame with bounded 8 MiB window.
        let mut encoder = zstd::stream::write::Encoder::new(age_writer, 3)
            .context("failed to initialize zstd encoder")?;
        encoder
            .window_log(ZSTD_WINDOW_LOG_MAX)
            .context("failed to configure zstd window log")?;

        let mut buf = vec![0u8; STREAM_BUF_BYTES];
        for member in &manifest.members {
            if member.disposition != MemberDisposition::Included {
                continue;
            }
            let src = payloads.get(&member.artifact_id).ok_or_else(|| {
                anyhow!(
                    "internal error: missing payload source for included member `{}`",
                    member.artifact_id
                )
            })?;

            encoder.write_all(&member.plaintext_bytes.to_be_bytes())?;
            let mut hasher = Sha256Hasher::new();
            let mut streamed: u64 = 0;

            match src {
                MemberPayloadSource::Bytes(bytes) => {
                    if bytes.len() as u64 != member.plaintext_bytes {
                        bail!(
                            "unstable_source: member `{}` byte length mismatch ({} != {})",
                            member.artifact_id,
                            bytes.len(),
                            member.plaintext_bytes
                        );
                    }
                    hasher.update(bytes);
                    encoder.write_all(bytes)?;
                    streamed = bytes.len() as u64;
                }
                MemberPayloadSource::FilePath(path) => {
                    let mut f = open_regular_no_follow(path)?;
                    loop {
                        let n = f.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        streamed = streamed
                            .checked_add(n as u64)
                            .ok_or_else(|| anyhow!("stream length overflow"))?;
                        if streamed > member.plaintext_bytes {
                            bail!(
                                "unstable_source: file {} grew while streaming `{}`",
                                path.display(),
                                member.artifact_id
                            );
                        }
                        hasher.update(&buf[..n]);
                        encoder.write_all(&buf[..n])?;
                    }
                }
            }

            if streamed != member.plaintext_bytes {
                bail!(
                    "unstable_source: member `{}` length changed during streaming ({} != {})",
                    member.artifact_id,
                    streamed,
                    member.plaintext_bytes
                );
            }
            let actual_hash = hasher.finalize();
            if !actual_hash.eq_ignore_ascii_case(&member.revision_sha256) {
                bail!(
                    "unstable_source: member `{}` digest changed during streaming (expected {}, got {})",
                    member.artifact_id,
                    member.revision_sha256,
                    actual_hash
                );
            }
        }

        // 3. Finish zstd single frame, then finish age final authenticated chunk.
        let age_writer = encoder.finish().context("failed to finalize zstd frame")?;
        let hashing = age_writer
            .finish()
            .map_err(|e| anyhow!("failed to finalize age encrypted stream: {e}"))?;
        let (file, archive_sha256, ciphertext_bytes) = hashing.finish();
        file.sync_all()
            .context("failed to fsync temporary .cbrain archive")?;
        Ok((archive_sha256, ciphertext_bytes))
    })();

    // R21 §2.4: Ownership-verified temporary archive cleanup (never deletes an independent
    // replacement installed at `tmp_name` during `pre_publish_check`!).
    let cleanup_tmp = |expected_sha_and_size: Option<(&str, u64)>| {
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::io::AsRawFd;
            let Some(exp_id) = created_tmp_id else {
                return;
            };
            let Ok(tmp_c) = CString::new(tmp_name.as_bytes()) else {
                return;
            };
            if let Some((exp_sha, exp_sz)) = expected_sha_and_size {
                let pfx = short_sibling_prefix(out_fname);
                let _ = verify_and_unlink_regular_held_fd_inner(
                    out_dir_fd.as_raw_fd(),
                    &tmp_c,
                    None,
                    pfx,
                    Some(exp_id),
                    None,
                    exp_sha,
                    exp_sz.max(MAX_DRY_MASTER_BYTES),
                    1,
                    VerifyUnlinkHooks::default(),
                );
            } else {
                let mut cur_st: libc::stat = unsafe { std::mem::zeroed() };
                #[allow(clippy::unnecessary_cast)]
                if unsafe {
                    libc::fstatat(
                        out_dir_fd.as_raw_fd(),
                        tmp_c.as_ptr(),
                        &mut cur_st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } == 0
                    && (cur_st.st_mode & libc::S_IFMT) == libc::S_IFREG
                    && (cur_st.st_dev as u64, cur_st.st_ino as u64) == exp_id
                    && (cur_st.st_nlink as u64) == 1
                {
                    let _ = unlinkat_checked(out_dir_fd.as_raw_fd(), &tmp_c, "temp archive");
                }
            }
        }
        #[cfg(not(unix))]
        {
            // R23 §2.4: Without OS inode-identity pinning, failure-path cleanup MUST preserve
            // unproven occupants at `tmp_path` instead of deleting an independent replacement!
            let _ = expected_sha_and_size;
        }
    };

    let (archive_sha256, ciphertext_bytes) = match result {
        Ok(ok) => ok,
        Err(e) => {
            cleanup_tmp(None);
            return Err(e);
        }
    };

    // Run stability/generation check BEFORE publishing or replacing `out_path` (P1-01)!
    if let Err(e) = pre_publish_check() {
        cleanup_tmp(Some((archive_sha256.as_str(), ciphertext_bytes)));
        return Err(e);
    }

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::AsRawFd;
        let tmp_c = CString::new(tmp_name.as_bytes())?;
        let target_c = CString::new(out_fname.as_bytes())?;
        let exp_id = created_tmp_id.ok_or_else(|| {
            anyhow!(
                "missing created temp archive identity for {}; refusing unverified publish (R22 §6.2)",
                out_path.display()
            )
        })?;
        // R22 §6.2: Re-verify `tmp_c` via FULL single-FD `(dev, ino)` + `st_nlink == 1` +
        // streamed ciphertext SHA-256 AFTER `pre_publish_check` so even a same-size in-place
        // modification can NEVER publish corrupted ciphertext under the reported digest!
        if verify_dir_entry_matches_dev_ino_and_sha_inner(
            out_dir_fd.as_raw_fd(),
            &tmp_c,
            Some(exp_id),
            Some(archive_sha256.as_str()),
            ciphertext_bytes.max(MAX_DRY_MASTER_BYTES),
            true,
            false,
            None,
        )? != DirEntryOwnership::Matches
        {
            bail!(
                "temporary archive for {} was modified or replaced concurrently during pre_publish_check; refusing to publish (R22 §6.2)",
                out_path.display()
            );
        }
        // R24 §5.4: Verify the live output parent pathname STILL matches `out_dir_fd` BEFORE
        // publishing so a swapped parent directory NEVER lets `force` renameat mutate a detached
        // original directory!
        let verify_live_parent_matches = || -> Result<std::os::unix::io::OwnedFd> {
            let mut orig_dir_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(out_dir_fd.as_raw_fd(), &mut orig_dir_st) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .context("failed to fstat output parent dir_fd during archive publish");
            }
            let fresh_parent_fd = open_dir_fd_contained(parent, None, false).with_context(|| {
                format!(
                    "output parent directory {} became unreachable during archive publish (R23/R24 §5.6)",
                    parent.display()
                )
            })?;
            let mut fresh_dir_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(fresh_parent_fd.as_raw_fd(), &mut fresh_dir_st) } != 0 {
                return Err(std::io::Error::last_os_error()).context(
                    "failed to fstat live output parent directory during archive publish",
                );
            }
            #[allow(clippy::unnecessary_cast)]
            if (fresh_dir_st.st_dev as u64, fresh_dir_st.st_ino as u64)
                != (orig_dir_st.st_dev as u64, orig_dir_st.st_ino as u64)
            {
                bail!(
                    "output parent directory {} was replaced concurrently during archive publish; refusing to publish or report destination path (R23/R24 §5.6)",
                    parent.display()
                );
            }
            Ok(fresh_parent_fd)
        };
        let _ = verify_live_parent_matches()?;
        if force {
            let rc = unsafe {
                libc::renameat(
                    out_dir_fd.as_raw_fd(),
                    tmp_c.as_ptr(),
                    out_dir_fd.as_raw_fd(),
                    target_c.as_ptr(),
                )
            };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                cleanup_tmp(Some((archive_sha256.as_str(), ciphertext_bytes)));
                return Err(err.into());
            }
            // R22 §6.2: Confirm `target_c` holds our exact published archive inode after renameat!
            let mut pub_st: libc::stat = unsafe { std::mem::zeroed() };
            #[allow(clippy::unnecessary_cast)]
            if unsafe {
                libc::fstatat(
                    out_dir_fd.as_raw_fd(),
                    target_c.as_ptr(),
                    &mut pub_st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
                || (pub_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                || (pub_st.st_dev as u64, pub_st.st_ino as u64) != exp_id
            {
                bail!(
                    "published archive {} does not hold expected staged inode after force renameat; refusing to report archive digest (R22 §6.2)",
                    out_path.display()
                );
            }
        } else {
            let rc = unsafe {
                libc::linkat(
                    out_dir_fd.as_raw_fd(),
                    tmp_c.as_ptr(),
                    out_dir_fd.as_raw_fd(),
                    target_c.as_ptr(),
                    0,
                )
            };
            let link_err = if rc < 0 {
                Some(std::io::Error::last_os_error())
            } else {
                None
            };
            if let Some(err) = link_err {
                cleanup_tmp(Some((archive_sha256.as_str(), ciphertext_bytes)));
                return Err(err).with_context(|| {
                    format!(
                        "refusing to overwrite existing archive {}",
                        out_path.display()
                    )
                });
            }
            // R22 §6.2: Confirm `target_c` received our exact `exp_id` AND that the paired
            // bracketed identity check succeeds before unlinking `tmp_c` or returning success!
            let mut pub_st: libc::stat = unsafe { std::mem::zeroed() };
            #[allow(clippy::unnecessary_cast)]
            if unsafe {
                libc::fstatat(
                    out_dir_fd.as_raw_fd(),
                    target_c.as_ptr(),
                    &mut pub_st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
                || (pub_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                || (pub_st.st_dev as u64, pub_st.st_ino as u64) != exp_id
            {
                cleanup_tmp(Some((archive_sha256.as_str(), ciphertext_bytes)));
                bail!(
                    "published archive {} does not hold expected staged inode after linkat; refusing to report archive digest (R22 §6.2)",
                    out_path.display()
                );
            }
            if bracketed_same_inode_nlink_check_strict(
                out_dir_fd.as_raw_fd(),
                &tmp_c,
                &target_c,
                false,
                Some(exp_id),
                Some(2),
                2,
            )?
            .is_some()
            {
                unlinkat_checked(out_dir_fd.as_raw_fd(), &tmp_c, "temp archive")?;
            } else {
                cleanup_tmp(Some((archive_sha256.as_str(), ciphertext_bytes)));
                bail!(
                    "temporary archive {} lost paired identity with published destination {} before cleanup; refusing to report clean publish (R22 §6.2)",
                    tmp_path.display(),
                    out_path.display()
                );
            }
        }
        fsync_dir_fd_strict(out_dir_fd.as_raw_fd())?;
        // R23/R24 §5.6: Re-verify the LIVE output parent pathname STILL resolves to `out_dir_fd`
        // AND holds our published `exp_id` AFTER publish as well!
        let fresh_parent_fd = verify_live_parent_matches()?;
        let mut live_pub_st: libc::stat = unsafe { std::mem::zeroed() };
        #[allow(clippy::unnecessary_cast)]
        if unsafe {
            libc::fstatat(
                fresh_parent_fd.as_raw_fd(),
                target_c.as_ptr(),
                &mut live_pub_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
            || (live_pub_st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || (live_pub_st.st_dev as u64, live_pub_st.st_ino as u64) != exp_id
        {
            bail!(
                "live output path {} does not hold published archive inode after parent verification (R23 §5.6)",
                out_path.display()
            );
        }
    }
    #[cfg(not(unix))]
    {
        // R22 §6.2: Verify `tmp_path` still matches exact ciphertext SHA-256 before publishing!
        let (recheck_sha, _) = stat_and_hash_regular_file_no_follow(
            &tmp_path,
            ciphertext_bytes.max(MAX_DRY_MASTER_BYTES),
        )?;
        if !recheck_sha.eq_ignore_ascii_case(&archive_sha256) {
            bail!(
                "temporary archive for {} changed concurrently during pre_publish_check; refusing to publish (R22 §6.2)",
                out_path.display()
            );
        }
        if force {
            if let Err(e) = fs::rename(&tmp_path, out_path) {
                cleanup_tmp(Some((archive_sha256.as_str(), ciphertext_bytes)));
                return Err(e.into());
            }
        } else if let Err(e) = fs::hard_link(&tmp_path, out_path) {
            cleanup_tmp(Some((archive_sha256.as_str(), ciphertext_bytes)));
            return Err(e).with_context(|| {
                format!(
                    "refusing to overwrite existing archive {}",
                    out_path.display()
                )
            });
        } else if let Ok(meta) = fs::symlink_metadata(&tmp_path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
            && meta.len() == ciphertext_bytes
            && let Ok((cur_sha, _)) = stat_and_hash_regular_file_no_follow(
                &tmp_path,
                ciphertext_bytes.max(MAX_DRY_MASTER_BYTES),
            )
            && cur_sha.eq_ignore_ascii_case(&archive_sha256)
        {
            let _ = fs::remove_file(&tmp_path);
        }
        fsync_dir_strict(parent)?;
    }

    Ok(WrittenArchiveSummary {
        archive_path: out_path.to_path_buf(),
        archive_sha256,
        manifest_sha256,
        ciphertext_bytes,
    })
}

fn build_encryptor(target: &EncryptTarget) -> Result<age::Encryptor> {
    match target {
        EncryptTarget::Recipient(r) => {
            age::Encryptor::with_recipients(std::iter::once(r.as_ref() as &dyn age::Recipient))
                .map_err(|e| anyhow!("age recipient error: {e}"))
        }
        EncryptTarget::Passphrase {
            passphrase,
            work_factor,
        } => {
            let mut rec = age::scrypt::Recipient::new(passphrase.clone());
            rec.set_work_factor(*work_factor);
            age::Encryptor::with_recipients(std::iter::once(&rec as &dyn age::Recipient))
                .map_err(|e| anyhow!("age scrypt recipient error: {e}"))
        }
    }
}

// ---------------------------------------------------------------------------
// Streaming Reader & Private Staging Verification
// ---------------------------------------------------------------------------

const MAX_AGE_HEADER_BYTES: usize = 1024 * 1024; // 1 MiB cap before age::Decryptor::new (P1-03)

/// Single-FD hashing reader whose digest & byte count remain accessible AFTER
/// `age::Decryptor` consumes the stream, eliminating pathname-reopen TOCTOU (P0-01).
struct SharedHashingReader<R: Read> {
    inner: R,
    state: Arc<Mutex<(Sha256Hasher, u64)>>,
}

impl<R: Read> SharedHashingReader<R> {
    fn new(inner: R) -> (Self, Arc<Mutex<(Sha256Hasher, u64)>>) {
        let state = Arc::new(Mutex::new((Sha256Hasher::new(), 0u64)));
        (
            Self {
                inner,
                state: Arc::clone(&state),
            },
            state,
        )
    }
}

impl<R: Read> Read for SharedHashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if let Ok(mut guard) = self.state.lock() {
            guard.0.update(&buf[..n]);
            guard.1 = guard.1.saturating_add(n as u64);
        }
        Ok(n)
    }
}

/// Bounded age v1 header pre-check on the ALREADY OPENED file descriptor before
/// handing it to `age::Decryptor::new` (prevents unbounded header allocation, P1-03).
fn check_bounded_age_header(file: &mut File) -> Result<()> {
    let mut prefix = vec![0u8; MAX_AGE_HEADER_BYTES.min(64 * 1024)];
    let mut read_total = 0usize;
    let mut found_end = false;
    let mut tail = Vec::new();
    while read_total < MAX_AGE_HEADER_BYTES {
        let n = file.read(&mut prefix)?;
        if n == 0 {
            break;
        }
        if read_total == 0 && !prefix[..n].starts_with(b"age-encryption.org/v1\n") {
            bail!("not an age v1 encrypted archive (invalid header banner)");
        }
        tail.extend_from_slice(&prefix[..n]);
        if tail.windows(5).any(|w| w == b"\n--- ") {
            found_end = true;
            break;
        }
        if tail.len() > 8 {
            let drain = tail.len() - 8;
            tail.drain(..drain);
        }
        read_total += n;
    }
    if !found_end {
        bail!("age header exceeds {MAX_AGE_HEADER_BYTES}-byte limit or is missing MAC separator");
    }
    file.rewind()
        .context("failed to rewind archive descriptor after header check")?;
    Ok(())
}

pub struct StagedArchive {
    pub staging_dir: PathBuf,
    pub archive_sha256: String,
    pub manifest_sha256: String,
    pub manifest: BrainManifest,
    /// `artifact_id -> staged file path` under `staging_dir/objects/`.
    pub staged_files: BTreeMap<String, PathBuf>,
    pub total_expanded_bytes: u64,
}

impl StagedArchive {
    pub fn cleanup(&self) {
        let _ = fs::remove_dir_all(&self.staging_dir);
    }

    /// Strict decrypted staging cleanup returning an error on any non-`NotFound` failure (P1-34 / P2-04).
    pub fn cleanup_strict(&self) -> Result<()> {
        match fs::remove_dir_all(&self.staging_dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| {
                format!(
                    "failed to remove decrypted staging directory {}",
                    self.staging_dir.display()
                )
            }),
        }
    }
}

/// Decrypt, authenticate, validate, and stage an entire `.cbrain` archive into
/// a newly created private `0700` staging directory.
///
/// Guarantees:
/// - Nothing outside `staging_dir` is touched.
/// - On ANY auth/format/digest/quota/trailing-bytes error, `staging_dir` is
///   deleted and an error is returned before any activation can occur.
pub fn read_and_stage_archive(
    archive_path: &Path,
    key: &DecryptKey,
    staging_dir: &Path,
) -> Result<StagedArchive> {
    create_private_dir_0700(staging_dir)?;
    let objects_dir = staging_dir.join("objects");
    create_private_dir_0700(&objects_dir)?;

    let run = (|| -> Result<StagedArchive> {
        let mut raw_file = open_regular_no_follow(archive_path)?;
        let file_len = raw_file.metadata()?.len();
        check_bounded_age_header(&mut raw_file)?;
        let (hashing, hash_state) = SharedHashingReader::new(raw_file);
        let buf_reader = BufReader::with_capacity(STREAM_BUF_BYTES, hashing);

        let decryptor =
            age::Decryptor::new(buf_reader).map_err(|e| format_age_decrypt_error(e, None))?;

        let mut age_reader = decrypt_stream(decryptor, key)?;

        // 1. Magic, format version, bounded manifest length.
        let mut magic = [0u8; 7];
        age_reader
            .read_exact(&mut magic)
            .context("truncated .cbrain magic header")?;
        if &magic != CBRAIN_MAGIC {
            bail!("not a .cbrain archive (invalid magic bytes)");
        }
        let mut ver_bytes = [0u8; 2];
        age_reader
            .read_exact(&mut ver_bytes)
            .context("truncated .cbrain version")?;
        let version = u16::from_be_bytes(ver_bytes);
        if version != CBRAIN_FORMAT_VERSION {
            bail!(
                "unsupported .cbrain format version {version} (expected {CBRAIN_FORMAT_VERSION})"
            );
        }
        let mut len_bytes = [0u8; 4];
        age_reader
            .read_exact(&mut len_bytes)
            .context("truncated .cbrain manifest length")?;
        let manifest_len = u32::from_be_bytes(len_bytes) as usize;
        if manifest_len == 0 || manifest_len > MAX_MANIFEST_BYTES {
            bail!("invalid .cbrain manifest length {manifest_len} (max {MAX_MANIFEST_BYTES})");
        }

        let mut manifest_bytes = vec![0u8; manifest_len];
        age_reader
            .read_exact(&mut manifest_bytes)
            .context("truncated .cbrain manifest body")?;
        let manifest_sha256 = sha256::hex_bytes(&manifest_bytes);

        let manifest: BrainManifest = parse_json_no_duplicate_keys(&manifest_bytes)
            .context("failed to parse .cbrain manifest")?;
        validate_manifest(&manifest)?;

        // 2. Single Zstandard frame with bounded 8 MiB window.
        let mut age_buf = BufReader::with_capacity(STREAM_BUF_BYTES, age_reader);
        let mut decoder = zstd::stream::read::Decoder::with_buffer(&mut age_buf)
            .context("failed to initialize zstd decoder")?
            .single_frame();
        decoder
            .window_log_max(ZSTD_WINDOW_LOG_MAX)
            .context("failed to set zstd window limit")?;

        let mut staged_files = BTreeMap::new();
        let mut total_expanded_bytes: u64 = 0;
        let mut buf = vec![0u8; STREAM_BUF_BYTES];
        #[cfg(unix)]
        let objects_dir_fd = open_dir_fd_contained(&objects_dir, Some(0o700), true)?;

        for (idx, member) in manifest.members.iter().enumerate() {
            if member.disposition != MemberDisposition::Included {
                continue;
            }
            let mut mlen_bytes = [0u8; 8];
            decoder.read_exact(&mut mlen_bytes).with_context(|| {
                format!(
                    "truncated member length for `{}` (index {idx})",
                    member.artifact_id
                )
            })?;
            let mlen = u64::from_be_bytes(mlen_bytes);
            if mlen != member.plaintext_bytes {
                bail!(
                    "member length mismatch for `{}`: stream says {mlen}, manifest says {}",
                    member.artifact_id,
                    member.plaintext_bytes
                );
            }
            let max_kind = member.kind.max_bytes();
            if mlen > max_kind {
                bail!(
                    "member `{}` stream size {mlen} exceeds limit {max_kind}",
                    member.artifact_id
                );
            }

            let obj_name = format!("{idx:06}-{}", &member.revision_sha256[..16]);
            let staged_path = objects_dir.join(&obj_name);
            let mut out = {
                #[cfg(unix)]
                {
                    use std::ffi::CString;
                    use std::os::unix::io::{AsRawFd, FromRawFd};
                    let name_c = CString::new(obj_name.as_bytes())?;
                    let raw_fd = unsafe {
                        libc::openat(
                            objects_dir_fd.as_raw_fd(),
                            name_c.as_ptr(),
                            libc::O_WRONLY
                                | libc::O_CREAT
                                | libc::O_EXCL
                                | libc::O_NOFOLLOW
                                | libc::O_CLOEXEC,
                            0o600 as libc::c_uint,
                        )
                    };
                    if raw_fd < 0 {
                        return Err(std::io::Error::last_os_error()).with_context(|| {
                            format!("failed to create staged object {}", staged_path.display())
                        });
                    }
                    unsafe { File::from_raw_fd(raw_fd) }
                }
                #[cfg(not(unix))]
                {
                    OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&staged_path)
                        .with_context(|| {
                            format!("failed to create staged object {}", staged_path.display())
                        })?
                }
            };

            let mut hasher = Sha256Hasher::new();
            let mut remaining = mlen;
            while remaining > 0 {
                let to_read = remaining.min(buf.len() as u64) as usize;
                let n = decoder.read(&mut buf[..to_read]).with_context(|| {
                    format!(
                        "truncated or corrupted payload while reading `{}`",
                        member.artifact_id
                    )
                })?;
                if n == 0 {
                    bail!(
                        "unexpected EOF inside zstd payload for member `{}` ({} bytes remaining)",
                        member.artifact_id,
                        remaining
                    );
                }
                total_expanded_bytes = total_expanded_bytes
                    .checked_add(n as u64)
                    .ok_or_else(|| anyhow!("total expanded bytes overflow"))?;
                if total_expanded_bytes > MAX_TOTAL_EXPANDED_BYTES {
                    bail!(
                        "decompression quota exceeded ({total_expanded_bytes} > {MAX_TOTAL_EXPANDED_BYTES} bytes)"
                    );
                }
                hasher.update(&buf[..n]);
                out.write_all(&buf[..n])?;
                remaining -= n as u64;
            }
            out.sync_all()?;

            let actual_hash = hasher.finalize();
            if !actual_hash.eq_ignore_ascii_case(&member.revision_sha256) {
                bail!(
                    "member digest mismatch for `{}`: expected {}, got {}",
                    member.artifact_id,
                    member.revision_sha256,
                    actual_hash
                );
            }
            staged_files.insert(member.artifact_id.clone(), staged_path);
        }

        // 3. Reject ANY trailing bytes inside zstd frame.
        let mut probe = [0u8; 1];
        if decoder.read(&mut probe)? != 0 {
            bail!("unexpected trailing bytes inside zstd payload frame");
        }
        drop(decoder);

        // 4. Reject ANY trailing plaintext bytes after the zstd single frame
        //    (this also drains age's authenticated final chunk and fails loudly
        //    if the ciphertext was truncated or modified!).
        if age_buf
            .read(&mut probe)
            .map_err(|e| anyhow!("archive authentication failed at end of stream: {e}"))?
            != 0
        {
            bail!("unexpected trailing plaintext bytes after zstd single frame");
        }

        // 5. Finalize the EXACT digest and byte count from the SAME opened FD
        //    that `age::Decryptor` authenticated (ZERO pathname reopen / P0-01!).
        let age_reader = age_buf.into_inner();
        drop(age_reader);
        let (hasher, verified_len) = Arc::try_unwrap(hash_state)
            .map_err(|_| anyhow!("internal error: archive stream still held"))?
            .into_inner()
            .map_err(|_| anyhow!("archive hash lock poisoned"))?;
        let archive_sha256 = hasher.finalize();
        if verified_len != file_len {
            bail!(
                "archive byte-count mismatch (trailing unauthenticated data or concurrent modification: consumed {verified_len}, expected {file_len})"
            );
        }

        Ok(StagedArchive {
            staging_dir: staging_dir.to_path_buf(),
            archive_sha256,
            manifest_sha256,
            manifest,
            staged_files,
            total_expanded_bytes,
        })
    })();

    if let Err(err) = run {
        if let Err(ce) = fs::remove_dir_all(staging_dir)
            && ce.kind() != std::io::ErrorKind::NotFound
        {
            return Err(err.context(format!(
                "additionally failed to remove decrypted staging directory {}: {ce}",
                staging_dir.display()
            )));
        }
        return Err(err);
    }
    run
}

fn format_age_decrypt_error(e: age::DecryptError, max_work_factor: Option<u8>) -> anyhow::Error {
    // Match `ExcessiveWork` explicitly without invoking `age::DecryptError::fmt`,
    // avoiding upstream shift/subtraction overflow when `required < target` or `required >= target + 32`.
    match e {
        age::DecryptError::ExcessiveWork { required, .. } => anyhow!(
            "age passphrase decryption rejected: scrypt KDF work factor 2^{required} exceeds allowed cap 2^{}",
            max_work_factor.unwrap_or(MAX_SCRYPT_LOG_N)
        ),
        age::DecryptError::DecryptionFailed => {
            anyhow!("age decryption failed (wrong key/passphrase or modified ciphertext)")
        }
        age::DecryptError::InvalidHeader => anyhow!("invalid or corrupted age header"),
        age::DecryptError::InvalidMac => {
            anyhow!("age header MAC verification failed (tampered archive)")
        }
        age::DecryptError::KeyDecryptionFailed => {
            anyhow!("wrong passphrase or key decryption failed")
        }
        age::DecryptError::NoMatchingKeys => {
            anyhow!("no matching age identity for this archive")
        }
        age::DecryptError::Io(ioe) => anyhow!("archive I/O error during decryption: {ioe}"),
        other => anyhow!("age decryption error: {other}"),
    }
}

fn decrypt_stream<'a, R: Read + 'a>(
    decryptor: age::Decryptor<R>,
    key: &DecryptKey,
) -> Result<Box<dyn Read + 'a>> {
    match key {
        DecryptKey::Identity(id) => {
            let reader = decryptor
                .decrypt(std::iter::once(id.as_ref()))
                .map_err(|e| format_age_decrypt_error(e, None))?;
            Ok(Box::new(reader))
        }
        DecryptKey::Passphrase {
            passphrase,
            max_work_factor,
        } => {
            let mut id = age::scrypt::Identity::new(passphrase.clone());
            id.set_max_work_factor(*max_work_factor);
            let reader = decryptor
                .decrypt(std::iter::once(&id as &dyn age::Identity))
                .map_err(|e| format_age_decrypt_error(e, Some(*max_work_factor)))?;
            Ok(Box::new(reader))
        }
    }
}

pub fn hash_regular_file_no_follow(path: &Path) -> Result<(String, u64)> {
    let mut f = open_regular_no_follow(path)?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((hasher.finalize(), total))
}

// ---------------------------------------------------------------------------
// Encrypted Transfer Receipt (Day-7 Delta Base)
// ---------------------------------------------------------------------------

/// Write an encrypted `TransferReceiptV1` (`CBRECEIPT\0` + version + JSON) via age.
pub fn write_encrypted_receipt(
    out_path: &Path,
    receipt: &TransferReceiptV1,
    target: &EncryptTarget,
    force: bool,
) -> Result<String> {
    if !force && out_path.exists() {
        bail!(
            "receipt file already exists at {} (pass --force to overwrite)",
            out_path.display()
        );
    }
    let json_bytes = serde_json::to_vec(receipt)?;
    if json_bytes.len() > MAX_RECEIPT_BYTES {
        bail!("transfer receipt exceeds maximum size ({MAX_RECEIPT_BYTES} bytes)");
    }
    let receipt_sha256 = sha256::hex_bytes(&json_bytes);

    let mut ciphertext = Vec::new();
    let encryptor = build_encryptor(target)?;
    let mut writer = encryptor
        .wrap_output(&mut ciphertext)
        .map_err(|e| anyhow!("receipt encryption setup failed: {e}"))?;
    writer.write_all(RECEIPT_MAGIC)?;
    writer.write_all(&RECEIPT_FORMAT_VERSION.to_be_bytes())?;
    writer.write_all(&(json_bytes.len() as u32).to_be_bytes())?;
    writer.write_all(&json_bytes)?;
    writer
        .finish()
        .map_err(|e| anyhow!("receipt encryption finish failed: {e}"))?;

    write_atomic_file_mode(out_path, &ciphertext, 0o600, force)?;
    Ok(receipt_sha256)
}

/// Read and verify an encrypted `TransferReceiptV1`.
pub fn read_encrypted_receipt(
    receipt_path: &Path,
    key: &DecryptKey,
) -> Result<(TransferReceiptV1, String)> {
    let raw = read_regular_bounded_no_follow(receipt_path, (MAX_RECEIPT_BYTES as u64) + 65536)?;
    let decryptor =
        age::Decryptor::new(io::Cursor::new(raw)).map_err(|e| format_age_decrypt_error(e, None))?;
    let mut reader = decrypt_stream(decryptor, key)?;

    let mut magic = [0u8; 10];
    reader
        .read_exact(&mut magic)
        .context("truncated transfer receipt magic")?;
    if &magic != RECEIPT_MAGIC {
        bail!("not a Constant transfer receipt (invalid magic)");
    }
    let mut ver_bytes = [0u8; 2];
    reader.read_exact(&mut ver_bytes)?;
    let version = u16::from_be_bytes(ver_bytes);
    if version != RECEIPT_FORMAT_VERSION {
        bail!("unsupported transfer receipt version {version}");
    }
    let mut len_bytes = [0u8; 4];
    reader.read_exact(&mut len_bytes)?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len == 0 || len > MAX_RECEIPT_BYTES {
        bail!("invalid transfer receipt payload size {len}");
    }
    let mut json_bytes = vec![0u8; len];
    reader.read_exact(&mut json_bytes)?;
    let mut probe = [0u8; 1];
    if reader.read(&mut probe)? != 0 {
        bail!("unexpected trailing bytes in transfer receipt");
    }

    let receipt_sha256 = sha256::hex_bytes(&json_bytes);
    let receipt: TransferReceiptV1 = parse_json_no_duplicate_keys(&json_bytes)
        .context("failed to parse transfer receipt JSON")?;
    if receipt.schema != TRANSFER_RECEIPT_SCHEMA {
        bail!("unexpected transfer receipt schema `{}`", receipt.schema);
    }
    Ok((receipt, receipt_sha256))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_manifest(payload: &[u8]) -> BrainManifest {
        BrainManifest {
            schema: BRAIN_MANIFEST_SCHEMA.to_string(),
            pack_id: Uuid::new_v4().to_string(),
            origin_id: Uuid::new_v4().to_string(),
            target_destination_id: None,
            created_at: "2026-12-16T00:00:00Z".to_string(),
            mode: PackMode::Full,
            base_receipt_sha256: None,
            vault_generation: "gen-1".to_string(),
            sanitizer_version: SANITIZER_VERSION.to_string(),
            capture_receipt: CaptureReceiptSummary::default(),
            repos: Vec::new(),
            members: vec![ArchiveMember {
                artifact_id: "core/claude/global-memory/MEMORY.md".to_string(),
                kind: MemberKind::ClaudeGlobalMemory,
                tier: ArchiveTier::Core,
                scope: ScopeKind::Global,
                scope_id: "global".to_string(),
                logical_path: "MEMORY.md".to_string(),
                revision_sha256: sha256::hex_bytes(payload),
                base_revision_sha256: None,
                plaintext_bytes: payload.len() as u64,
                disposition: MemberDisposition::Included,
                meta: BTreeMap::new(),
            }],
            skill_links: Vec::new(),
            omissions: Vec::new(),
            reauth_checklist: Vec::new(),
        }
    }

    #[test]
    fn duplicate_json_keys_are_rejected_at_any_depth() {
        let ok = parse_json_value_no_duplicate_keys(br#"{"a": 1, "b": {"c": 2}}"#);
        assert!(ok.is_ok());

        let dup_top = parse_json_value_no_duplicate_keys(br#"{"a": 1, "a": 2}"#);
        assert!(dup_top.is_err());

        let dup_nested = parse_json_value_no_duplicate_keys(br#"{"outer": [{"k": 1, "k": 2}]}"#);
        assert!(dup_nested.is_err());
    }

    #[test]
    fn archive_roundtrip_and_adversarial_controls() {
        let dir = std::env::temp_dir().join(format!("cbrain-arch-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        let (sk, pk) = generate_pq_keypair();
        let target = parse_recipient_str(&pk).unwrap();
        let key = parse_identity_str(&sk).unwrap();

        let payload = b"# Global Memory\nAlways use strict invariants.\n";
        let manifest = test_manifest(payload);
        let mut payloads = BTreeMap::new();
        payloads.insert(
            manifest.members[0].artifact_id.clone(),
            MemberPayloadSource::Bytes(payload.to_vec()),
        );

        let out_path = dir.join("test.cbrain");
        let summary = write_encrypted_archive(&out_path, &manifest, &payloads, &target, false)
            .expect("write archive");
        assert!(out_path.is_file());

        // 1. Valid decrypt + stage succeeds and matches exact bytes.
        let stage1 = dir.join("stage-ok");
        let staged = read_and_stage_archive(&out_path, &key, &stage1).expect("stage ok");
        assert_eq!(staged.archive_sha256, summary.archive_sha256);
        assert_eq!(staged.manifest_sha256, summary.manifest_sha256);
        let read_back = fs::read(&staged.staged_files[&manifest.members[0].artifact_id]).unwrap();
        assert_eq!(read_back, payload);
        staged.cleanup();

        // 2. Wrong identity fails cleanly and removes staging dir.
        let (other_sk, _) = generate_pq_keypair();
        let wrong_key = parse_identity_str(&other_sk).unwrap();
        let stage_wrong = dir.join("stage-wrong");
        assert!(read_and_stage_archive(&out_path, &wrong_key, &stage_wrong).is_err());
        assert!(!stage_wrong.exists());

        // 3. Corrupted ciphertext byte fails cleanly.
        let mut tampered = fs::read(&out_path).unwrap();
        let last = tampered.len() - 5;
        tampered[last] ^= 0xff;
        let bad_path = dir.join("tampered.cbrain");
        fs::write(&bad_path, &tampered).unwrap();
        let stage_bad = dir.join("stage-bad");
        assert!(read_and_stage_archive(&bad_path, &key, &stage_bad).is_err());
        assert!(!stage_bad.exists());

        // 4. Truncated stream fails cleanly.
        let raw = fs::read(&out_path).unwrap();
        let trunc_path = dir.join("truncated.cbrain");
        fs::write(&trunc_path, &raw[..raw.len() - 10]).unwrap();
        let stage_trunc = dir.join("stage-trunc");
        assert!(read_and_stage_archive(&trunc_path, &key, &stage_trunc).is_err());

        // 5. Trailing unauthenticated bytes appended after age stream fail cleanly!
        let mut with_trail = raw.clone();
        with_trail.extend_from_slice(b"TRAILING_GARBAGE");
        let trail_path = dir.join("trailing.cbrain");
        fs::write(&trail_path, &with_trail).unwrap();
        let stage_trail = dir.join("stage-trail");
        assert!(
            read_and_stage_archive(&trail_path, &key, &stage_trail).is_err(),
            "trailing bytes after age stream must be rejected"
        );

        // 6. Tier spoofing rejected before streaming!
        let mut spoof = manifest.clone();
        spoof.members[0].kind = MemberKind::ClaudeHookScript;
        spoof.members[0].tier = ArchiveTier::Core; // LIE!
        assert!(validate_manifest(&spoof).is_err());

        // 7. Path traversal rejected!
        let mut trav = manifest.clone();
        trav.members[0].logical_path = "../etc/passwd".to_string();
        assert!(validate_manifest(&trav).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scrypt_passphrase_rejects_excessive_kdf_work_factor() {
        let dir = std::env::temp_dir().join(format!("cbrain-scrypt-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        let pass = SecretString::from("correct-horse-battery-staple".to_string());
        // Encrypt with a low fast work factor for unit test speed (log_n = 12) and verify
        // max_work_factor = 10 rejects it immediately without spinning!
        let target = EncryptTarget::Passphrase {
            passphrase: pass.clone(),
            work_factor: 12,
        };
        let payload = b"hello scrypt";
        let manifest = test_manifest(payload);
        let mut payloads = BTreeMap::new();
        payloads.insert(
            manifest.members[0].artifact_id.clone(),
            MemberPayloadSource::Bytes(payload.to_vec()),
        );
        let out_path = dir.join("pass.cbrain");
        write_encrypted_archive(&out_path, &manifest, &payloads, &target, false).unwrap();

        let too_low_cap = DecryptKey::Passphrase {
            passphrase: pass.clone(),
            max_work_factor: 10,
        };
        assert!(
            read_and_stage_archive(&out_path, &too_low_cap, &dir.join("stage-cap")).is_err(),
            "scrypt work factor above cap must be rejected"
        );

        let ok_cap = DecryptKey::Passphrase {
            passphrase: pass,
            max_work_factor: MAX_SCRYPT_LOG_N,
        };
        let staged = read_and_stage_archive(&out_path, &ok_cap, &dir.join("stage-ok")).unwrap();
        staged.cleanup();

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn r9_unsupported_exchange_recovery_and_in_place_same_inode_content_guard() {
        let dir = std::env::temp_dir().join(format!("cbrain-r9-fs-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        // 1. R8-P0-01 (vacant dest on unsupported-exchange FS): `allow_exchange = false` MUST
        //    restore `.quarantine-*` directly into vacant `dest` without requiring `RENAME_SWAP`!
        let dest_vac = dir.join("vacant.json");
        let q_vac = dir.join(".vacant.json.quarantine-r9");
        fs::write(&q_vac, b"ORIGINAL_A_IN_QUARANTINE").unwrap();
        let q_vac_ino = stat_dev_ino_no_follow(&q_vac).unwrap();
        swap_back_displaced_if_dest_owned_inner(
            &dest_vac,
            &q_vac,
            None,
            &sha256::hex_bytes(b"STAGED_B"),
            q_vac_ino,
            None,
            "r9-vac",
            false,
            |_, _| Ok(()),
        )
        .unwrap();
        assert_eq!(
            fs::read(&dest_vac).unwrap(),
            b"ORIGINAL_A_IN_QUARANTINE",
            "R8-P0-01: unsupported-exchange recovery must restore quarantined A into vacant dest"
        );
        assert!(!q_vac.exists());

        // 2. R8-P0-01 & R9-04 (occupied dest holding our B on unsupported-exchange FS): 2-phase
        //    fallback probes capability, journals `.rm-swapback-*` BEFORE renameat, verifies B
        //    (inode+sha), detaches B, restores unexpected C into dest, and unlinks B!
        let dest_occ = dir.join("occupied.json");
        let q_occ = dir.join(".occupied.json.swap-r9");
        fs::write(&dest_occ, b"OUR_TX_B").unwrap();
        fs::write(&q_occ, b"UNEXPECTED_C").unwrap();
        let b_ino = stat_dev_ino_no_follow(&dest_occ).unwrap();
        let c_ino = stat_dev_ino_no_follow(&q_occ).unwrap();
        let mut logged_secondary: Vec<(PathBuf, (u64, u64))> = Vec::new();
        swap_back_displaced_if_dest_owned_inner(
            &dest_occ,
            &q_occ,
            Some(b_ino),
            &sha256::hex_bytes(b"OUR_TX_B"),
            c_ino,
            None,
            "r9-occ",
            false,
            |rm_path, exp_id| {
                // Precondition: callback MUST fire BEFORE `renameat(dest -> rm_path)` so `dest`
                // still exists and `rm_path` does NOT exist yet!
                assert!(
                    dest_occ.exists() && !rm_path.exists(),
                    "R9-04: secondary detach WAL callback must fire BEFORE renameat!"
                );
                logged_secondary.push((rm_path.to_path_buf(), exp_id));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(logged_secondary.len(), 1);
        assert!(
            logged_secondary[0]
                .0
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.contains(".rm-swapback-")),
            "R9-04: must journal .rm-swapback-* sibling before detach"
        );
        assert_eq!(logged_secondary[0].1, b_ino);
        assert_eq!(fs::read(&dest_occ).unwrap(), b"UNEXPECTED_C");
        assert!(!q_occ.exists());

        // 3. R8-P0-01 (occupied dest holding 4th writer D on unsupported-exchange FS): leaves D
        //    untouched and preserves C non-replacing under `.recovered-conflict-*`!
        let dest_d = dir.join("fourth.json");
        let q_d = dir.join(".fourth.json.swap-r9d");
        fs::write(&dest_d, b"FOURTH_WRITER_D").unwrap();
        fs::write(&q_d, b"DISPLACED_C_KEEP").unwrap();
        let cd_ino = stat_dev_ino_no_follow(&q_d).unwrap();
        swap_back_displaced_if_dest_owned_inner(
            &dest_d,
            &q_d,
            Some(b_ino),
            &sha256::hex_bytes(b"OUR_TX_B"),
            cd_ino,
            None,
            "r9-4th",
            false,
            |_, _| Ok(()),
        )
        .unwrap();
        assert_eq!(fs::read(&dest_d).unwrap(), b"FOURTH_WRITER_D");
        assert_eq!(
            fs::read(dir.join(".fourth.json.recovered-conflict-r9-4th")).unwrap(),
            b"DISPLACED_C_KEEP"
        );

        // 4. R8-P0-02 (in-place same-inode modification during live verified unlink):
        //    4a: pre-existing in-place edit on same inode -> refused before detach!
        let inplace_a = dir.join("inplace-pre.txt");
        fs::write(&inplace_a, b"TX_CREATED_B").unwrap();
        let sha_b = sha256::hex_bytes(b"TX_CREATED_B");
        let ino_a = stat_dev_ino_no_follow(&inplace_a).unwrap();
        // Overwrite IN-PLACE (`fs::write` opens existing file with O_TRUNC, keeping exact same inode!).
        fs::write(&inplace_a, b"USER_INPLACE_EDIT_C").unwrap();
        assert_eq!(
            stat_dev_ino_no_follow(&inplace_a).unwrap(),
            ino_a,
            "precondition: fs::write must retain the exact same inode"
        );
        let removed_pre =
            unlink_in_dir_fd_if_dev_ino_and_sha_with_wal(&inplace_a, ino_a, Some(&sha_b), |_| {
                Ok(())
            })
            .unwrap();
        assert!(
            !removed_pre,
            "R8-P0-02: must refuse to unlink in-place edited file on same inode"
        );
        assert_eq!(fs::read(&inplace_a).unwrap(), b"USER_INPLACE_EDIT_C");

        //    4b: TOCTOU mid-callback in-place edit on SAME inode between pre-check and `renameat` ->
        //    post-detach FD SHA check detects mismatch and restores C non-replacing!
        let inplace_b = dir.join("inplace-toctou.txt");
        fs::write(&inplace_b, b"TX_CREATED_B").unwrap();
        let ino_b = stat_dev_ino_no_follow(&inplace_b).unwrap();
        let removed_toctou = unlink_in_dir_fd_if_dev_ino_and_sha_with_wal(
            &inplace_b,
            ino_b,
            Some(&sha_b),
            |_qpath| {
                fs::write(&inplace_b, b"USER_INPLACE_TOCTOU_C").unwrap();
                assert_eq!(stat_dev_ino_no_follow(&inplace_b).unwrap(), ino_b);
                Ok(())
            },
        )
        .unwrap();
        assert!(
            !removed_toctou,
            "R8-P0-02: post-detach FD SHA check MUST reject in-place edit on same inode!"
        );
        assert_eq!(
            fs::read(&inplace_b).unwrap(),
            b"USER_INPLACE_TOCTOU_C",
            "R8-P0-02: post-detach mismatch MUST restore same-inode user edit back to target"
        );

        //    5. R9-05 (mid-read open-FD overwrite of ALREADY-HASHED block 0 during pass 1):
        //    Create a 128 KiB file (> 64 KiB `STREAM_BUF_BYTES`), keep an open writable FD to it,
        //    and during pass 1 (right after block 0 is hashed!) overwrite bytes 0..16 via `pwrite`
        //    through the open FD! Pass 1's streamed SHA STILL matches original B, but post-read
        //    `fstat` + confirming 2nd pass MUST catch the mid-read edit and restore the modified
        //    file intact instead of unlinking it!
        let mid_read_target = dir.join("mid-read-block0.bin");
        let original_buf = vec![b'B'; 128 * 1024];
        fs::write(&mid_read_target, &original_buf).unwrap();
        let sha_orig = sha256::hex_bytes(&original_buf);
        let mid_ino = stat_dev_ino_no_follow(&mid_read_target).unwrap();
        let open_writer = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&mid_read_target)
            .unwrap();
        let writer_fd = std::os::unix::io::AsRawFd::as_raw_fd(&open_writer);
        let mid_hook = || {
            let patch = b"CONCURRENT_EDIT!";
            let written = unsafe {
                libc::pwrite(
                    writer_fd,
                    patch.as_ptr() as *const libc::c_void,
                    patch.len(),
                    0,
                )
            };
            assert_eq!(written as usize, patch.len());
        };
        let removed_mid = unlink_in_dir_fd_if_dev_ino_and_sha_inner(
            &mid_read_target,
            mid_ino,
            Some(&sha_orig),
            MAX_DRY_MASTER_BYTES,
            |_| Ok(()),
            VerifyUnlinkHooks {
                pass1_hook: Some(&mid_hook),
                skip_open_fd_check_for_test: true,
                ..Default::default()
            },
        )
        .unwrap();
        drop(open_writer);
        assert!(
            !removed_mid,
            "R9-05: mid-read overwrite of already-hashed block 0 MUST refuse unlink!"
        );
        let after_bytes = fs::read(&mid_read_target).unwrap();
        assert_eq!(&after_bytes[..16], b"CONCURRENT_EDIT!");
        assert_eq!(after_bytes.len(), original_buf.len());

        //    5b. R10-02 (pass-2 overwrite of already-hashed block 0 — defense-in-depth fallback):
        let pass2_target = dir.join("pass2-block0.bin");
        fs::write(&pass2_target, &original_buf).unwrap();
        let pass2_ino = stat_dev_ino_no_follow(&pass2_target).unwrap();
        let pass2_writer = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&pass2_target)
            .unwrap();
        let pass2_fd = std::os::unix::io::AsRawFd::as_raw_fd(&pass2_writer);
        let pass2_hook = || {
            let patch = b"PASS2_OVERWRITE!";
            let written = unsafe {
                libc::pwrite(
                    pass2_fd,
                    patch.as_ptr() as *const libc::c_void,
                    patch.len(),
                    0,
                )
            };
            assert_eq!(written as usize, patch.len());
        };
        let removed_pass2 = unlink_in_dir_fd_if_dev_ino_and_sha_inner(
            &pass2_target,
            pass2_ino,
            Some(&sha_orig),
            MAX_DRY_MASTER_BYTES,
            |_| Ok(()),
            VerifyUnlinkHooks {
                pass2_hook: Some(&pass2_hook),
                skip_open_fd_check_for_test: true,
                ..Default::default()
            },
        )
        .unwrap();
        drop(pass2_writer);
        assert!(
            !removed_pass2,
            "R10-02: pass-2 overwrite of block 0 MUST refuse unlink!"
        );
        assert_eq!(&fs::read(&pass2_target).unwrap()[..16], b"PASS2_OVERWRITE!");

        //    5c. R10-02 (post-verification / pre-`unlinkat` open-FD write — defense-in-depth rescue):
        let pre_unlink_target = dir.join("post-verify-pre-unlink.bin");
        fs::write(&pre_unlink_target, &original_buf).unwrap();
        let pre_unlink_ino = stat_dev_ino_no_follow(&pre_unlink_target).unwrap();
        let pre_unlink_writer = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&pre_unlink_target)
            .unwrap();
        let pre_unlink_fd = std::os::unix::io::AsRawFd::as_raw_fd(&pre_unlink_writer);
        let pre_unlink_hook = || {
            let patch = b"POST_VERIFY_RACE";
            let written = unsafe {
                libc::pwrite(
                    pre_unlink_fd,
                    patch.as_ptr() as *const libc::c_void,
                    patch.len(),
                    0,
                )
            };
            assert_eq!(written as usize, patch.len());
        };
        let removed_pre_unlink = unlink_in_dir_fd_if_dev_ino_and_sha_inner(
            &pre_unlink_target,
            pre_unlink_ino,
            Some(&sha_orig),
            MAX_DRY_MASTER_BYTES,
            |_| Ok(()),
            VerifyUnlinkHooks {
                pre_unlink_hook: Some(&pre_unlink_hook),
                skip_open_fd_check_for_test: true,
                ..Default::default()
            },
        )
        .unwrap();
        drop(pre_unlink_writer);
        assert!(
            !removed_pre_unlink,
            "R10-02: post-verification / pre-unlinkat open-FD write MUST be caught & rescued!"
        );
        let rescued_bytes = fs::read(&pre_unlink_target).unwrap();
        assert_eq!(&rescued_bytes[..16], b"POST_VERIFY_RACE");
        assert_eq!(rescued_bytes.len(), original_buf.len());
        assert_eq!(
            stat_dev_ino_no_follow(&pre_unlink_target).unwrap(),
            pre_unlink_ino,
            "R15 Blocker #3: pre-unlink concurrent edit MUST stay durably linked and restore its exact original inode without unlinking!"
        );

        //    5d. R10-02 (unsupported-FS fallback intervening write to detached `.rm-swapback-*`
        //    AFTER `swap_c -> target_c` publication — real production path with NO pre-open FD!):
        let fb_dest = dir.join("fallback-intervene.json");
        let fb_swap = dir.join(".fallback-intervene.json.swap-r10");
        fs::write(&fb_dest, b"TX_INSTALLED_B").unwrap();
        fs::write(&fb_swap, b"ORIGINAL_PREIMAGE_A").unwrap();
        let fb_b_ino = stat_dev_ino_no_follow(&fb_dest).unwrap();
        let fb_a_ino = stat_dev_ino_no_follow(&fb_swap).unwrap();
        let after_pub = |rm_path: &Path| {
            use std::io::{Seek, SeekFrom};
            let mut f = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(rm_path)
                .unwrap();
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(b"INTERVENED!!").unwrap();
            f.sync_all().unwrap();
        };
        let fb_res = swap_back_displaced_if_dest_owned_with_hooks(
            &fb_dest,
            &fb_swap,
            Some(fb_b_ino),
            &sha256::hex_bytes(b"TX_INSTALLED_B"),
            fb_a_ino,
            None,
            "r10-fb",
            false,
            |_, _| Ok(()),
            Some(&after_pub),
        );
        assert!(
            fb_res.is_err(),
            "R10-02: unsupported-FS fallback MUST fail & preserve when detached rm_c was modified during swap_c -> target_c publication"
        );
        assert_eq!(fs::read(&fb_dest).unwrap(), b"ORIGINAL_PREIMAGE_A");
        let preserved_rm = dir.join(".fallback-intervene.json.recovered-conflict-r10-fb-rm");
        assert!(
            preserved_rm.is_file(),
            "R10-02: modified detached rm_c MUST be preserved non-replacing at {}",
            preserved_rm.display()
        );
        assert!(
            fs::read(&preserved_rm)
                .unwrap()
                .starts_with(b"INTERVENED!!"),
            "R10-02: preserved fallback conflict file must retain intervening edit verbatim"
        );

        //    5e. Round-12 Blocker #2 (live uncooperative open FD — NO flock! — refuses unlink &
        //    replace BEFORE `unlinkat`, keeping the file durably on disk across crash!):
        let live_fd_target = dir.join("live-open-fd-uncooperative.json");
        fs::write(&live_fd_target, b"UNCOOPERATIVE_OPEN_FD_ORIG").unwrap();
        let live_fd_sha = sha256::hex_bytes(b"UNCOOPERATIVE_OPEN_FD_ORIG");
        let live_fd_ino = stat_dev_ino_no_follow(&live_fd_target).unwrap();
        let (_, live_fd_stat) =
            stat_and_hash_regular_file_no_follow(&live_fd_target, 1024 * 1024).unwrap();
        let uncoop_writer = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&live_fd_target)
            .unwrap();
        let mut wal_detached = false;
        let unlink_open_res = unlink_in_dir_fd_if_dev_ino_and_sha_with_wal(
            &live_fd_target,
            live_fd_ino,
            Some(&live_fd_sha),
            |_| {
                wal_detached = true;
                Ok(())
            },
        );
        assert!(
            unlink_open_res.is_err(),
            "Blocker #2: live uncooperative open FD MUST return retryable Err BEFORE unlinkat, got {unlink_open_res:?}"
        );
        assert!(
            !wal_detached,
            "Blocker #2: pre-check must refuse before detaching live target when another FD is open"
        );
        let rep_open_res = replace_atomic_checked_preimage_mode_with_swap_wal(
            &live_fd_target,
            b"REPLACEMENT_BLOCKED_BY_FD",
            0o600,
            live_fd_stat,
            Some(&live_fd_sha),
            |_, _| Ok(()),
        );
        assert!(
            rep_open_res.is_err(),
            "Blocker #2/#3: live uncooperative open FD MUST return retryable Err (NOT PreimageDrifted!), got {rep_open_res:?}"
        );
        drop(uncoop_writer);
        assert_eq!(
            fs::read(&live_fd_target).unwrap(),
            b"UNCOOPERATIVE_OPEN_FD_ORIG"
        );

        //    5e-ii. Cross-process uncooperative open FD (no flock, separate OS process!):
        {
            use std::io::{BufRead, BufReader};
            use std::process::{Command, Stdio};
            let mut child = Command::new("/bin/sh")
                .arg("-c")
                .arg("exec 3<\"$1\"; echo READY; read _wait")
                .arg("sh")
                .arg(&live_fd_target)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("spawn child holder");
            let mut line = String::new();
            BufReader::new(child.stdout.take().unwrap())
                .read_line(&mut line)
                .unwrap();
            assert_eq!(line.trim(), "READY");
            let xproc_res = unlink_in_dir_fd_if_dev_ino_and_sha_with_wal(
                &live_fd_target,
                live_fd_ino,
                Some(&live_fd_sha),
                |_| Ok(()),
            );
            let _ = child.stdin.take();
            let _ = child.wait();
            assert!(
                xproc_res.is_err(),
                "Blocker #2: separate-process uncooperative open FD MUST return retryable Err BEFORE unlinkat, got {xproc_res:?}"
            );
            assert_eq!(
                fs::read(&live_fd_target).unwrap(),
                b"UNCOOPERATIVE_OPEN_FD_ORIG"
            );
        }

        //    5f. Round-12 Blocker #3 (advisory flock contention WITHOUT modifying content returns
        //    retryable Err, NEVER Ok(false) and NEVER Ok(PreimageDrifted)!):
        let locked_target = dir.join("flock-contended.json");
        fs::write(&locked_target, b"FLOCK_UNCHANGED_B").unwrap();
        let locked_sha = sha256::hex_bytes(b"FLOCK_UNCHANGED_B");
        let locked_ino = stat_dev_ino_no_follow(&locked_target).unwrap();
        let (_, locked_stat) =
            stat_and_hash_regular_file_no_follow(&locked_target, 1024 * 1024).unwrap();
        let lock_holder = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&locked_target)
            .unwrap();
        let rc_lock = unsafe {
            libc::flock(
                std::os::unix::io::AsRawFd::as_raw_fd(&lock_holder),
                libc::LOCK_EX | libc::LOCK_NB,
            )
        };
        assert_eq!(rc_lock, 0);
        let unlink_locked = unlink_in_dir_fd_if_dev_ino_and_sha_with_wal(
            &locked_target,
            locked_ino,
            Some(&locked_sha),
            |_| Ok(()),
        );
        assert!(
            unlink_locked.is_err(),
            "Blocker #3: flock contention MUST return Err, NOT Ok(false): {unlink_locked:?}"
        );
        let rep_locked = replace_atomic_checked_preimage_mode_with_swap_wal(
            &locked_target,
            b"BACKUP_A",
            0o600,
            locked_stat,
            Some(&locked_sha),
            |_, _| Ok(()),
        );
        assert!(
            rep_locked.is_err(),
            "Blocker #3: flock contention MUST return Err, NOT PreimageDrifted: {rep_locked:?}"
        );
        drop(lock_holder);
        // Once the lock and FD are released, conditional replace succeeds cleanly!
        let rep_after_unlock = replace_atomic_checked_preimage_mode_with_swap_wal(
            &locked_target,
            b"BACKUP_A",
            0o600,
            locked_stat,
            Some(&locked_sha),
            |_, _| Ok(()),
        )
        .unwrap();
        assert_eq!(rep_after_unlock, CheckedReplaceResult::Replaced);
        assert_eq!(fs::read(&locked_target).unwrap(), b"BACKUP_A");

        //    5g. Round-12 Blocker #5 (`.swap-*` staging hard-link with st_nlink == 2 cleanup):
        let fb_hl_dest = dir.join("fallback-swap-hl.json");
        let fb_hl_swap = dir.join(".fallback-swap-hl.json.swap-r12");
        fs::write(&fb_hl_swap, b"FALLBACK_LINKAT_B").unwrap();
        fs::hard_link(&fb_hl_swap, &fb_hl_dest).unwrap();
        let hl_ino = stat_dev_ino_no_follow(&fb_hl_dest).unwrap();
        let hl_sha = sha256::hex_bytes(b"FALLBACK_LINKAT_B");
        assert!(
            unlink_staging_hardlink_if_owned_with_mode(&fb_hl_swap, None, hl_ino, &hl_sha, None)
                .expect("Blocker #5: .swap-* hard-link cleanup must succeed"),
            "Blocker #5: must unlink owned .swap-* hard-link"
        );
        assert!(!fb_hl_swap.exists());
        assert_eq!(fs::read(&fb_hl_dest).unwrap(), b"FALLBACK_LINKAT_B");

        //    5h. Round-12 Blocker #5 (`EACCES` on inaccessible parent directory MUST NOT be
        //    concealed as absent by `!parent.exists()` when running non-root!):
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            let locked_dir = dir.join("eacces-parent");
            fs::create_dir_all(&locked_dir).unwrap();
            let hidden_file = locked_dir.join("secret.json");
            let hidden_stage = locked_dir.join(".secret.json.tmp-r12");
            let hidden_q = locked_dir.join(".secret.json.rm-r12");
            fs::write(&hidden_file, b"DATA").unwrap();
            fs::write(&hidden_stage, b"DATA").unwrap();
            fs::write(&hidden_q, b"DATA").unwrap();
            let hidden_ino = stat_dev_ino_no_follow(&hidden_file).unwrap();
            let hidden_sha = sha256::hex_bytes(b"DATA");
            fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).unwrap();
            let e_stage = unlink_staging_hardlink_if_owned_with_mode(
                &hidden_stage,
                None,
                hidden_ino,
                &hidden_sha,
                None,
            );
            let e_unlink = unlink_in_dir_fd_if_dev_ino_and_sha_with_wal(
                &hidden_file,
                hidden_ino,
                Some(&hidden_sha),
                |_| Ok(()),
            );
            let e_rec =
                reconcile_quarantine_unlink(&hidden_file, &hidden_q, hidden_ino, Some(&hidden_sha));
            let e_raw = unlink_in_dir_fd(&hidden_file);
            let e_stat = stat_dev_ino_no_follow_strict(&hidden_file);
            fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(
                e_stage.is_err(),
                "Blocker #5: EACCES must propagate from unlink_staging_hardlink_if_owned"
            );
            assert!(
                e_unlink.is_err(),
                "Blocker #5: EACCES must propagate from unlink_in_dir_fd_if_dev_ino_and_sha_with_wal"
            );
            assert!(
                e_rec.is_err(),
                "Blocker #5: EACCES must propagate from reconcile_quarantine_unlink"
            );
            assert!(
                e_raw.is_err(),
                "Blocker #5: EACCES must propagate from unlink_in_dir_fd"
            );
            assert!(
                e_stat.is_err(),
                "Blocker #5: EACCES must propagate from stat_dev_ino_no_follow_strict"
            );
        }

        //    6. R9-02 (bound exceeded returns Err, NOT Ok(false) Mismatch!):
        let over_bound = dir.join("over-bound.bin");
        fs::write(&over_bound, vec![b'X'; 4096]).unwrap();
        let ob_ino = stat_dev_ino_no_follow(&over_bound).unwrap();
        let ob_sha = sha256::hex_bytes(&vec![b'X'; 4096]);
        let bound_res = unlink_in_dir_fd_if_dev_ino_and_sha_bounded_with_wal(
            &over_bound,
            ob_ino,
            Some(&ob_sha),
            1024,
            |_| Ok(()),
        );
        assert!(
            bound_res.is_err(),
            "R9-02: exceeding ownership verification bound must fail loudly (Err), NOT return Ok(false)!"
        );
        assert!(over_bound.exists());

        //    7. R12 Blocker #3 (`SwapBackOutcome::PreservedConflict` on extra hard link):
        let hl_b_dest = dir.join("hl-conflict-b.json");
        let hl_b_alias = dir.join("hl-conflict-b-extra.json");
        let hl_a_swap = dir.join(".hl-conflict-b.json.swap-r13");
        fs::write(&hl_b_dest, b"TX_INSTALLED_B_LINKED").unwrap();
        fs::hard_link(&hl_b_dest, &hl_b_alias).unwrap();
        fs::write(&hl_a_swap, b"ORIGINAL_PREIMAGE_A").unwrap();
        let b_hl_ino = stat_dev_ino_no_follow(&hl_b_dest).unwrap();
        let a_hl_ino = stat_dev_ino_no_follow(&hl_a_swap).unwrap();
        let a_hl_sha = sha256::hex_bytes(b"ORIGINAL_PREIMAGE_A");
        let hl_outcome = swap_back_displaced_if_dest_owned_inner(
            &hl_b_dest,
            &hl_a_swap,
            Some(b_hl_ino),
            &sha256::hex_bytes(b"TX_INSTALLED_B_LINKED"),
            a_hl_ino,
            Some((a_hl_sha.as_str(), 0o700)),
            "r13-hl",
            true,
            |_, _| Ok(()),
        )
        .unwrap();
        assert_eq!(
            hl_outcome,
            SwapBackOutcome::PreservedConflict,
            "R12 Blocker #3: swap-back over extra-hard-linked B must report PreservedConflict!"
        );
        assert_eq!(fs::read(&hl_b_dest).unwrap(), b"TX_INSTALLED_B_LINKED");
        assert!(
            dir.join(".hl-conflict-b.json.recovered-conflict-r13-hl")
                .is_file()
        );

        //    8. R12 Blocker #4 & R14 Blocker #2 (interrupted `linkat(quarantine -> dest)` two-link
        //    alias cleanup + restoring `0o700` mode from `0o400` after barrier crash):
        let rest_dest = dir.join("restored-q.json");
        let rest_q = dir.join(".restored-q.json.quarantine-r13");
        fs::write(&rest_q, b"RESTORED_ORIG_A").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&rest_q, fs::Permissions::from_mode(0o400)).unwrap();
        }
        fs::hard_link(&rest_q, &rest_dest).unwrap();
        let rq_ino = stat_dev_ino_no_follow(&rest_dest).unwrap();
        let rq_sha = sha256::hex_bytes(b"RESTORED_ORIG_A");
        assert!(
            unlink_restored_hardlink_alias_if_same_as_dest(
                &rest_q,
                &rest_dest,
                rq_ino,
                &rq_sha,
                Some(0o700),
            )
            .unwrap(),
            "R12 Blocker #4: restored .quarantine-* alias must unlink cleanly when dest shares (dev, ino)"
        );
        assert!(!rest_q.exists());
        assert_eq!(fs::read(&rest_dest).unwrap(), b"RESTORED_ORIG_A");
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::symlink_metadata(&rest_dest)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700,
                "R14 Blocker #2: alias cleanup must restore recorded 0o700 mode from 0o400!"
            );
        }
        assert_eq!(
            std::os::unix::fs::MetadataExt::nlink(&fs::symlink_metadata(&rest_dest).unwrap()),
            1,
            "R12 Blocker #4: dest st_nlink must drop cleanly from 2 back to 1"
        );

        //    8a-ii. R14 Blocker #5 (`unlink_same_inode_private_alias_if_nlink2` drops redundant
        //    private alias for an unexpected 3rd-party object `C` without conflict renaming!):
        let c_dest = dir.join("unexpected-c.json");
        let c_swap = dir.join(".unexpected-c.json.swap-r14");
        fs::write(&c_swap, b"UNEXPECTED_THIRD_PARTY_C").unwrap();
        fs::hard_link(&c_swap, &c_dest).unwrap();
        assert!(
            unlink_same_inode_private_alias_if_nlink2(&c_swap, &c_dest).unwrap(),
            "R14 Blocker #5: same-inode private alias for unexpected C must unlink cleanly"
        );
        assert!(!c_swap.exists());
        assert_eq!(fs::read(&c_dest).unwrap(), b"UNEXPECTED_THIRD_PARTY_C");
        assert_eq!(
            std::os::unix::fs::MetadataExt::nlink(&fs::symlink_metadata(&c_dest).unwrap()),
            1
        );

        //    8a-iii. R15 Blocker #2 (alias cleanup MUST NOT alter `dest` permissions when `alias`
        //    is absent OR when `dest` content has independently changed in place!):
        let indep_dest = dir.join("indep-edited.sh");
        let absent_alias = dir.join(".indep-edited.sh.swap-r15-absent");
        fs::write(&indep_dest, b"INDEPENDENT_EDITED_CONTENT").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&indep_dest, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let indep_ino = stat_dev_ino_no_follow(&indep_dest).unwrap();
        let orig_sha_before_edit = sha256::hex_bytes(b"ORIGINAL_HOOK_BEFORE_EDIT");
        assert!(
            !unlink_restored_hardlink_alias_if_same_as_dest(
                &absent_alias,
                &indep_dest,
                indep_ino,
                &orig_sha_before_edit,
                Some(0o700),
            )
            .unwrap()
        );
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::symlink_metadata(&indep_dest)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600,
                "R15 Blocker #2: absent alias MUST NOT alter independently modified dest permissions!"
            );
        }
        // Even if a two-link alias exists, drifted content MUST NOT alter dest permissions either:
        let drifted_alias = dir.join(".indep-edited.sh.swap-r15-drifted");
        fs::hard_link(&indep_dest, &drifted_alias).unwrap();
        assert!(
            !unlink_restored_hardlink_alias_if_same_as_dest(
                &drifted_alias,
                &indep_dest,
                indep_ino,
                &orig_sha_before_edit,
                Some(0o700),
            )
            .unwrap()
        );
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::symlink_metadata(&indep_dest)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600,
                "R15 Blocker #2: content mismatch MUST NOT alter dest permissions!"
            );
        }
        let _ = fs::remove_file(&drifted_alias);

        //    8a-iv. R15 Blocker #2/#3 (production-path non-unlink exit with active open FD on a
        //    `0o700` file MUST return BusyRetryable BEFORE unlink AND preserve `0o700` mode!):
        let busy_hook = dir.join(".busy-hook.sh.swap-r15");
        fs::write(&busy_hook, b"#!/bin/sh\necho BUSY\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&busy_hook, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let busy_ino = stat_dev_ino_no_follow(&busy_hook).unwrap();
        let busy_sha = sha256::hex_bytes(b"#!/bin/sh\necho BUSY\n");
        let busy_fd = fs::File::open(&busy_hook).unwrap();
        let busy_dir_fd = open_dir_fd_contained(&dir, None, false).unwrap();
        let busy_c = std::ffi::CString::new(".busy-hook.sh.swap-r15").unwrap();
        let busy_outcome = verify_and_unlink_regular_held_fd_inner(
            std::os::unix::io::AsRawFd::as_raw_fd(&busy_dir_fd),
            &busy_c,
            None,
            "busy-hook.sh",
            Some(busy_ino),
            None,
            &busy_sha,
            MAX_DRY_MASTER_BYTES,
            1,
            VerifyUnlinkHooks::default(),
        )
        .unwrap();
        drop(busy_fd);
        assert!(
            matches!(busy_outcome, VerifyUnlinkOutcome::BusyRetryable(_)),
            "R15 Blocker #3: live open FD MUST return BusyRetryable on production path (got {busy_outcome:?})"
        );
        assert!(busy_hook.is_file());
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::symlink_metadata(&busy_hook)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700,
                "R15 Blocker #2: BusyRetryable exit MUST preserve exact 0o700 mode!"
            );
        }

        //    8a-v. R15 Blocker #3 (concurrent directory-entry replacement `C` (`I_C != I_B`) in the
        //    microsecond after pre-check and BEFORE quarantine rename MUST NOT destroy `C` — `C` is
        //    atomically moved back to `name_c` with its exact inode & bytes intact!):
        let repl_target = dir.join(".race-repl.json.swap-r15");
        fs::write(&repl_target, b"OLD_TX_OWNED_B").unwrap();
        let repl_b_ino = stat_dev_ino_no_follow(&repl_target).unwrap();
        let repl_b_sha = sha256::hex_bytes(b"OLD_TX_OWNED_B");
        let repl_c_staging = dir.join("race-repl-c-src.tmp");
        fs::write(&repl_c_staging, b"CONCURRENT_REPLACEMENT_C").unwrap();
        let repl_c_ino = stat_dev_ino_no_follow(&repl_c_staging).unwrap();
        assert_ne!(repl_c_ino, repl_b_ino);
        let repl_hook = || {
            fs::rename(&repl_c_staging, &repl_target).unwrap();
        };
        let repl_dir_fd = open_dir_fd_contained(&dir, None, false).unwrap();
        let repl_c_name = std::ffi::CString::new(".race-repl.json.swap-r15").unwrap();
        let repl_outcome = verify_and_unlink_regular_held_fd_inner(
            std::os::unix::io::AsRawFd::as_raw_fd(&repl_dir_fd),
            &repl_c_name,
            None,
            "race-repl.json",
            Some(repl_b_ino),
            None,
            &repl_b_sha,
            MAX_DRY_MASTER_BYTES,
            1,
            VerifyUnlinkHooks {
                pre_unlink_hook: Some(&repl_hook),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            matches!(repl_outcome, VerifyUnlinkOutcome::MismatchBeforeUnlink),
            "R15 Blocker #3: concurrent directory-entry replacement MUST return MismatchBeforeUnlink (got {repl_outcome:?})"
        );
        assert_eq!(
            fs::read(&repl_target).unwrap(),
            b"CONCURRENT_REPLACEMENT_C",
            "R15 Blocker #3: concurrent replacement C MUST NOT be destroyed!"
        );
        assert_eq!(
            stat_dev_ino_no_follow(&repl_target).unwrap(),
            repl_c_ino,
            "R15 Blocker #3: concurrent replacement C MUST preserve its exact inode!"
        );
        let leftover_iso = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().ends_with(".iso"));
        assert!(
            !leftover_iso,
            "R16 Blocker #3: no leftover .iso sibling may remain after restoring C!"
        );

        //    8a-vi. R16 Blocker #3 (directory-entry replacement of `{name}.iso` with independent C
        //    AFTER isolation + post-isolation streamed hash and BEFORE `unlinkat(iso_c)` MUST NOT
        //    destroy C!):
        let iso_race_target = dir.join(".post-iso-race.json.swap-r16");
        let iso_race_iso = dir.join(".post-iso-race.json.swap-r16.iso");
        fs::write(&iso_race_target, b"LARGE_B_PAYLOAD").unwrap();
        let iso_b_ino = stat_dev_ino_no_follow(&iso_race_target).unwrap();
        let iso_b_sha = sha256::hex_bytes(b"LARGE_B_PAYLOAD");
        let iso_c_src = dir.join("post-iso-c-src.tmp");
        fs::write(&iso_c_src, b"INDEPENDENT_C_OVER_ISO").unwrap();
        let iso_c_ino = stat_dev_ino_no_follow(&iso_c_src).unwrap();
        let post_hash_hook = || {
            fs::rename(&iso_c_src, &iso_race_iso).unwrap();
        };
        let iso_race_c = std::ffi::CString::new(".post-iso-race.json.swap-r16").unwrap();
        let iso_race_outcome = verify_and_unlink_regular_held_fd_inner(
            std::os::unix::io::AsRawFd::as_raw_fd(&repl_dir_fd),
            &iso_race_c,
            None,
            "post-iso-race.json",
            Some(iso_b_ino),
            None,
            &iso_b_sha,
            MAX_DRY_MASTER_BYTES,
            1,
            VerifyUnlinkHooks {
                post_iso_hash_hook: Some(&post_hash_hook),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            matches!(iso_race_outcome, VerifyUnlinkOutcome::MismatchBeforeUnlink),
            "R16 Blocker #3: replacement over .iso during post-isolation hash MUST return MismatchBeforeUnlink (got {iso_race_outcome:?})"
        );
        assert_eq!(
            fs::read(&iso_race_iso).unwrap(),
            b"INDEPENDENT_C_OVER_ISO",
            "R16 Blocker #3: independent C renamed over .iso during hashing MUST NOT be unlinked!"
        );
        assert_eq!(
            stat_dev_ino_no_follow(&iso_race_iso).unwrap(),
            iso_c_ino,
            "R16 Blocker #3: independent C MUST preserve its exact inode!"
        );
        let _ = fs::remove_file(&iso_race_iso);

        //    8a-vii. R16/R17 Blocker #3 (interrupted single-link isolation recovery via deterministic
        //    `.iso` suffix: restores frozen `0400` single-link inode back to recorded `0700` AND
        //    moves `.iso` back to its journaled name!):
        let iso_rec_swap = dir.join(".iso-rec.sh.swap-r16");
        let iso_rec_iso = dir.join(".iso-rec.sh.swap-r16.iso");
        fs::write(&iso_rec_iso, b"#!/bin/sh\necho FROZEN\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&iso_rec_iso, fs::Permissions::from_mode(0o400)).unwrap();
        }
        let iso_rec_ino = stat_dev_ino_no_follow(&iso_rec_iso).unwrap();
        let iso_rec_sha = sha256::hex_bytes(b"#!/bin/sh\necho FROZEN\n");
        recover_interrupted_iso_sibling(&iso_rec_swap, &[(iso_rec_ino, &iso_rec_sha, 0o700)])
            .unwrap();
        assert!(!iso_rec_iso.exists());
        assert!(iso_rec_swap.is_file());
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::symlink_metadata(&iso_rec_swap)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700,
                "R16 Blocker #3: interrupted frozen .iso MUST restore recorded 0o700 mode!"
            );
        }
        let _ = fs::remove_file(&iso_rec_swap);

        //    8a-viii. R16 Blocker #2 (exact `0755` permission preservation via `fchmod_exact_unix`
        //    independent of process umask!):
        let mode755_dest = dir.join("exec-755.sh");
        fs::write(&mode755_dest, b"#!/bin/sh\necho OLD\n").unwrap();
        let (old_755_sha, old_755_stat) =
            stat_and_hash_regular_file_no_follow(&mode755_dest, MAX_DRY_MASTER_BYTES).unwrap();
        let rep_755 = replace_atomic_checked_preimage_mode_with_swap_wal(
            &mode755_dest,
            b"#!/bin/sh\necho NEW755\n",
            0o755,
            old_755_stat,
            Some(old_755_sha.as_str()),
            |_, _| Ok(()),
        )
        .unwrap();
        assert_eq!(rep_755, CheckedReplaceResult::Replaced);
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::symlink_metadata(&mode755_dest)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o755,
                "R16 Blocker #2: fchmod_exact_unix MUST preserve exact 0o755 bits regardless of umask!"
            );
        }

        //    8b. R12 Blocker #4 (interrupted `linkat(.rm-* -> dest)` for an edited file in
        //    `reconcile_quarantine_unlink` also drops the alias cleanly!):
        let rq2_dest = dir.join("restored-rm-edited.json");
        let rq2_rm = dir.join(".restored-rm-edited.json.rm-r13");
        fs::write(&rq2_rm, b"UNEXPECTED_EDITED_C").unwrap();
        fs::hard_link(&rq2_rm, &rq2_dest).unwrap();
        let rq2_ino = stat_dev_ino_no_follow(&rq2_dest).unwrap();
        reconcile_quarantine_unlink(
            &rq2_dest,
            &rq2_rm,
            rq2_ino,
            Some(&sha256::hex_bytes(b"EXPECTED_OLD_B")),
        )
        .unwrap();
        assert!(!rq2_rm.exists());
        assert_eq!(fs::read(&rq2_dest).unwrap(), b"UNEXPECTED_EDITED_C");
        assert_eq!(
            std::os::unix::fs::MetadataExt::nlink(&fs::symlink_metadata(&rq2_dest).unwrap()),
            1
        );

        //    9. R12 Blocker #2 (macOS UID scan fails closed when file is group/world-writable):
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::fs::PermissionsExt;
            let gw_file = dir.join("group-writable-r13.json");
            fs::write(&gw_file, b"GROUP_WRITABLE_DATA").unwrap();
            fs::set_permissions(&gw_file, fs::Permissions::from_mode(0o664)).unwrap();
            let gw_ino = stat_dev_ino_no_follow(&gw_file).unwrap();
            let gw_sha = sha256::hex_bytes(b"GROUP_WRITABLE_DATA");
            let gw_res = unlink_in_dir_fd_if_dev_ino_and_sha_with_wal(
                &gw_file,
                gw_ino,
                Some(&gw_sha),
                |_| Ok(()),
            );
            assert!(
                gw_res.is_err(),
                "R12 Blocker #2: group-writable 0o664 file MUST fail closed on macOS UID libproc scan!"
            );
            assert!(gw_file.is_file());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn r10_09_longest_publishable_filename_publish_replace_and_unlink() {
        let dir = std::env::temp_dir().join(format!("cbrain-r10-09-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        // Exercise BOTH 220-byte AND exact 255-byte POSIX NAME_MAX filenames (`R10-09`)!
        for name_len in [220usize, 255usize] {
            let long_name = format!("{}.md", "a".repeat(name_len - 3));
            assert_eq!(long_name.len(), name_len);
            let dest = dir.join(&long_name);

            let v1 = b"LONG_NAME_V1";
            let v1_sha = sha256::hex_bytes(v1);
            let mut recorded_staging: Option<PathBuf> = None;
            let id1 = publish_atomic_no_replace_with_owner_and_staging_wal(
                &dest,
                v1,
                0o600,
                |_id, stg| {
                    recorded_staging = stg;
                    Ok(())
                },
            )
            .unwrap_or_else(|e| {
                panic!("R10-09: publish {name_len}-byte filename must succeed: {e}")
            })
            .expect("R10-09: must publish fresh file");
            assert!(recorded_staging.is_some());
            assert_eq!(fs::read(&dest).unwrap(), v1);

            let (_, stat1) = stat_and_hash_regular_file_no_follow(&dest, 1024 * 1024).unwrap();
            let v2 = b"LONG_NAME_V2";
            let v2_sha = sha256::hex_bytes(v2);
            let rep = replace_atomic_checked_preimage_mode_with_swap_wal(
                &dest,
                v2,
                0o600,
                stat1,
                Some(&v1_sha),
                |_, _| Ok(()),
            )
            .unwrap_or_else(|e| {
                panic!("R10-09: replace {name_len}-byte filename must succeed: {e}")
            });
            assert_eq!(rep, CheckedReplaceResult::Replaced);
            assert_eq!(fs::read(&dest).unwrap(), v2);

            // Conditional verified unlink (runs fixed-length capability probe + bounded `.rm-*`!)
            let id2 = stat_dev_ino_no_follow(&dest).unwrap();
            assert_ne!(id1, id2);
            let removed = unlink_in_dir_fd_if_dev_ino_and_sha_with_wal(
                &dest,
                id2,
                Some(&v2_sha),
                |_| Ok(()),
            )
            .unwrap_or_else(|e| {
                panic!(
                    "R10-09: verified unlink of {name_len}-byte filename must succeed without ENAMETOOLONG: {e}"
                )
            });
            assert!(removed);
            assert!(!dest.exists());

            // Unsupported-FS fallback swap-back on `{name_len}`-byte filename
            fs::write(&dest, b"FOURTH_WRITER_LONG").unwrap();
            let pfx = short_sibling_prefix(&long_name);
            let tag = format!("r10-09-{name_len}");
            let swap_path = dir.join(format!(".{pfx}.swap-{tag}"));
            fs::write(&swap_path, b"DISPLACED_LONG").unwrap();
            let swap_ino = stat_dev_ino_no_follow(&swap_path).unwrap();
            swap_back_displaced_if_dest_owned_inner(
                &dest,
                &swap_path,
                Some(id2),
                &v2_sha,
                swap_ino,
                None,
                &tag,
                false,
                |_, _| Ok(()),
            )
            .unwrap_or_else(|e| {
                panic!(
                    "R10-09: unsupported-FS fallback swap-back on {name_len}-byte filename must succeed: {e}"
                )
            });
            assert_eq!(fs::read(&dest).unwrap(), b"FOURTH_WRITER_LONG");
            assert_eq!(
                fs::read(dir.join(format!(".{pfx}.recovered-conflict-{tag}"))).unwrap(),
                b"DISPLACED_LONG"
            );
            let _ = fs::remove_file(&dest);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn r17_archive_audit_closure_controls() {
        use std::ffi::CString;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::os::unix::io::AsRawFd;

        let dir = std::env::temp_dir().join(format!("cbrain-r17-archive-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let dir_fd = open_dir_fd_contained(&dir, None, false).unwrap();

        // 1. R17 Blocker #3a: `link_and_unlink_noreplace_in_dir_fd` mismatch preserves BOTH `src`
        //    (`A`) AND independent `C` renamed over `dst` (never unlinks `C`!) — AND the inverse
        //    case where `src` is replaced preserves `dst` (`A`'s last surviving link!).
        {
            let src = dir.join("fb-src-a");
            let dst = dir.join("fb-dst");
            let c_tmp = dir.join("fb-c-tmp");
            fs::write(&src, b"ORIG_A_DATA").unwrap();
            fs::write(&c_tmp, b"INDEPENDENT_C_DATA").unwrap();
            let a_ino = stat_dev_ino_no_follow(&src).unwrap();
            let c_ino = stat_dev_ino_no_follow(&c_tmp).unwrap();
            let src_c = CString::new("fb-src-a").unwrap();
            let dst_c = CString::new("fb-dst").unwrap();
            let hook_replace_dst = || {
                fs::rename(&c_tmp, &dst).unwrap();
            };
            let err = link_and_unlink_noreplace_in_dir_fd_with_hooks(
                dir_fd.as_raw_fd(),
                &src_c,
                &dst_c,
                Some(&hook_replace_dst),
                None,
                None,
            )
            .expect_err("R17 #3a: dst replacement after linkat MUST return EAGAIN");
            assert_eq!(err.raw_os_error(), Some(libc::EAGAIN));
            assert_eq!(
                fs::read(&dst).unwrap(),
                b"INDEPENDENT_C_DATA",
                "R17 #3a: independent C renamed over dst MUST survive untouched!"
            );
            assert_eq!(stat_dev_ino_no_follow(&dst).unwrap(), c_ino);
            assert_eq!(
                fs::read(&src).unwrap(),
                b"ORIG_A_DATA",
                "R17 #3a: original src A MUST survive untouched!"
            );
            assert_eq!(stat_dev_ino_no_follow(&src).unwrap(), a_ino);
            assert_eq!(fs::symlink_metadata(&src).unwrap().nlink(), 1);

            // Inverse race: `src` is replaced with `D` after `linkat(src, dst)` -> `dst` is now
            // A's ONLY surviving link and MUST NOT be unlinked!
            let src2 = dir.join("fb-src2-a");
            let dst2 = dir.join("fb-dst2");
            let d_tmp = dir.join("fb-d-tmp");
            fs::write(&src2, b"LAST_LINK_A").unwrap();
            fs::write(&d_tmp, b"REPLACEMENT_D").unwrap();
            let a2_ino = stat_dev_ino_no_follow(&src2).unwrap();
            let d_ino = stat_dev_ino_no_follow(&d_tmp).unwrap();
            let src2_c = CString::new("fb-src2-a").unwrap();
            let dst2_c = CString::new("fb-dst2").unwrap();
            let hook_replace_src = || {
                fs::rename(&d_tmp, &src2).unwrap();
            };
            let err2 = link_and_unlink_noreplace_in_dir_fd_with_hooks(
                dir_fd.as_raw_fd(),
                &src2_c,
                &dst2_c,
                Some(&hook_replace_src),
                None,
                None,
            )
            .expect_err("R17 #3a: src replacement after linkat MUST return EAGAIN");
            assert_eq!(err2.raw_os_error(), Some(libc::EAGAIN));
            assert_eq!(
                fs::read(&dst2).unwrap(),
                b"LAST_LINK_A",
                "R17 #3a: dst holding A's last surviving link MUST NOT be unlinked!"
            );
            assert_eq!(stat_dev_ino_no_follow(&dst2).unwrap(), a2_ino);
            assert_eq!(fs::read(&src2).unwrap(), b"REPLACEMENT_D");
            assert_eq!(stat_dev_ino_no_follow(&src2).unwrap(), d_ino);
        }

        // 2. R17 Blocker #3b(A): Interrupted fallback `linkat(P, P.iso)` crashing before
        //    `unlinkat(P)` leaves BOTH `P` and `P.iso` pointing to the exact same regular inode
        //    (even when frozen to `0400`). `recover_interrupted_iso_sibling` MUST drop ONLY
        //    `P.iso` (NOT fail with `EEXIST`) and restore `P`'s recorded `0700` mode once single-link!
        {
            let p = dir.join(".two-name.sh.swap-r17");
            let p_iso = dir.join(".two-name.sh.swap-r17.iso");
            let payload = b"#!/bin/sh\necho TWO_NAME_FALLBACK\n";
            let sha = sha256::hex_bytes(payload);
            fs::write(&p, payload).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o400)).unwrap();
            fs::hard_link(&p, &p_iso).unwrap();
            let ino = stat_dev_ino_no_follow(&p).unwrap();
            assert_eq!(fs::symlink_metadata(&p).unwrap().nlink(), 2);

            recover_interrupted_iso_sibling(&p, &[(ino, &sha, 0o700)]).expect(
                "R17 #3b(A): interrupted two-name fallback P + P.iso MUST recover cleanly!",
            );
            assert!(!p_iso.exists(), "redundant P.iso must be removed");
            assert!(p.is_file(), "primary P must survive");
            assert_eq!(fs::symlink_metadata(&p).unwrap().nlink(), 1);
            assert_eq!(
                fs::symlink_metadata(&p).unwrap().permissions().mode() & 0o777,
                0o700,
                "single-link frozen P matching (dev, ino, sha) must restore recorded 0o700 mode"
            );
        }

        // 3. R17 Blocker #2(A): `recover_interrupted_iso_sibling` MUST NEVER chmod a multi-link
        //    `0400` inode (even when content matches!) OR a single-link content-drifted `0400` inode!
        {
            // Case A: 2-link edited 0400 inode (`dest` + `P.iso`)
            let dest = dir.join("edited-0400-dest.json");
            let p = dir.join(".edited-0400-dest.json.tmp-r17");
            let p_iso = dir.join(".edited-0400-dest.json.tmp-r17.iso");
            let orig_sha = sha256::hex_bytes(b"ORIG_STATE");
            fs::write(&dest, b"EDITED_STATE").unwrap();
            fs::hard_link(&dest, &p_iso).unwrap();
            fs::set_permissions(&dest, fs::Permissions::from_mode(0o400)).unwrap();
            let ino = stat_dev_ino_no_follow(&dest).unwrap();

            recover_interrupted_iso_sibling(&p, &[(ino, &orig_sha, 0o600)]).unwrap();
            assert!(!p_iso.exists());
            assert!(p.is_file());
            assert_eq!(
                fs::symlink_metadata(&dest).unwrap().permissions().mode() & 0o777,
                0o400,
                "R17 #2(A): edited 2-link 0400 inode MUST NOT be chmodded to 0600!"
            );
            let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o600));

            // Case B: 2-link UNEDITED 0400 inode (`dest2` + `P2.iso`) — Constant NEVER freezes
            // multi-link inodes so `0400` on `nlink == 2` MUST be preserved untouched!
            let dest2 = dir.join("unedited-2link-0400.sh");
            let p2 = dir.join(".unedited-2link-0400.sh.tmp-r17");
            let p2_iso = dir.join(".unedited-2link-0400.sh.tmp-r17.iso");
            let payload2 = b"#!/bin/sh\necho KEEP_0400\n";
            let sha2 = sha256::hex_bytes(payload2);
            fs::write(&dest2, payload2).unwrap();
            fs::hard_link(&dest2, &p2_iso).unwrap();
            fs::set_permissions(&dest2, fs::Permissions::from_mode(0o400)).unwrap();
            let ino2 = stat_dev_ino_no_follow(&dest2).unwrap();

            recover_interrupted_iso_sibling(&p2, &[(ino2, &sha2, 0o755)]).unwrap();
            assert_eq!(
                fs::symlink_metadata(&dest2).unwrap().permissions().mode() & 0o777,
                0o400,
                "R17 #2(A): 2-link 0400 inode MUST NOT be chmodded to 0755!"
            );
            let _ = fs::set_permissions(&dest2, fs::Permissions::from_mode(0o600));

            // Case C: 1-link content-drifted 0400 inode -> MUST NOT be chmodded!
            let p3 = dir.join(".drifted-1link-0400.sh.swap-r17");
            let p3_iso = dir.join(".drifted-1link-0400.sh.swap-r17.iso");
            fs::write(&p3_iso, b"USER_EDITED_CONTENT").unwrap();
            fs::set_permissions(&p3_iso, fs::Permissions::from_mode(0o400)).unwrap();
            let ino3 = stat_dev_ino_no_follow(&p3_iso).unwrap();

            recover_interrupted_iso_sibling(&p3, &[(ino3, &orig_sha, 0o755)]).unwrap();
            assert_eq!(
                fs::symlink_metadata(&p3).unwrap().permissions().mode() & 0o777,
                0o400,
                "R17 #2(A): content-drifted single-link 0400 inode MUST NOT be chmodded to 0755!"
            );
            let _ = fs::set_permissions(&p3, fs::Permissions::from_mode(0o600));
        }

        // 4. R17 Blocker #1(A): `stat_and_hash_regular_file_stable_no_follow_with_hook` MUST fail
        //    loudly if failed `B` is renamed back over `C` while hashing `C`!
        {
            let target = dir.join("codex-rollout-stable-race.jsonl");
            let failed_b_src = dir.join("failed-b-source.jsonl");
            let c_bytes = vec![b'C'; STREAM_BUF_BYTES * 2 + 17];
            fs::write(&target, &c_bytes).unwrap();
            fs::write(&failed_b_src, b"FAILED_B_PAYLOAD").unwrap();
            let (ok_sha, ok_stat) =
                stat_and_hash_regular_file_stable_no_follow(&target, MAX_DRY_MASTER_BYTES)
                    .expect("positive control: unmodified target must pass stable hash");
            assert_eq!(ok_sha, sha256::hex_bytes(&c_bytes));
            assert!(ok_stat.is_some());

            let rename_b_back = || {
                fs::rename(&failed_b_src, &target).unwrap();
            };
            let race_err = stat_and_hash_regular_file_stable_no_follow_with_hook(
                &target,
                MAX_DRY_MASTER_BYTES,
                Some(&rename_b_back),
            )
            .expect_err("R17 #1(A): renaming failed B back over C mid-hash MUST fail closed!");
            let race_msg = format!("{race_err:#}");
            assert!(
                race_msg.contains("changed concurrently")
                    || race_msg.contains("replaced concurrently"),
                "unexpected stable-hash race error: {race_msg}"
            );
            assert_eq!(fs::read(&target).unwrap(), b"FAILED_B_PAYLOAD");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn r18_archive_audit_closure_controls() {
        use std::ffi::CString;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::os::unix::io::AsRawFd;

        let dir = std::env::temp_dir().join(format!("cbrain-r18-archive-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let dir_fd = open_dir_fd_contained(&dir, None, false).unwrap();

        // 1. R18 Finding #1: `unlink_regular_if_owned_held_fd` preserves independent replacement C
        //    even if C has identical content (new inode) OR different content!
        {
            let bak = dir.join(".constant-comp-preimage-r18.bak");
            fs::write(&bak, b"ORIGINAL_BACKUP_A").unwrap();
            let orig_ino = stat_dev_ino_no_follow(&bak).unwrap();
            let orig_sha = sha256::hex_bytes(b"ORIGINAL_BACKUP_A");
            let c_tmp = dir.join("indep-c-same-bytes.tmp");
            fs::write(&c_tmp, b"ORIGINAL_BACKUP_A").unwrap();
            fs::rename(&c_tmp, &bak).unwrap();
            let c_ino = stat_dev_ino_no_follow(&bak).unwrap();
            assert_ne!(orig_ino, c_ino);
            assert_eq!(
                unlink_regular_if_owned_held_fd(&bak, Some(orig_ino), &orig_sha).unwrap(),
                VerifiedUnlinkStatus::DifferentInode,
                "R18/R20 #1/#6: replaced backup (new inode) MUST NOT be unlinked!"
            );
            assert_eq!(stat_dev_ino_no_follow(&bak).unwrap(), c_ino);
            assert_eq!(
                unlink_regular_if_owned_held_fd(&bak, Some(c_ino), &orig_sha).unwrap(),
                VerifiedUnlinkStatus::Unlinked,
                "positive control: exact owned backup must unlink cleanly"
            );
            assert!(!bak.exists());
            assert_eq!(
                unlink_regular_if_owned_held_fd(&bak, Some(c_ino), &orig_sha).unwrap(),
                VerifiedUnlinkStatus::AlreadyAbsent
            );
        }

        // 2. R18 Finding #2 (Repro A): `recover_interrupted_iso_sibling_with_hook` replacing
        //    `P.iso` with independent single-link `C` AFTER `fstatat(P.iso)` and BEFORE
        //    `fstatat(P)` MUST fail closed and preserve BOTH `P` (`A`) AND `P.iso` (`C`)!
        {
            let p = dir.join(".iso-race-r18.swap");
            let p_iso = dir.join(".iso-race-r18.swap.iso");
            let c_tmp = dir.join("indep-c-over-piso.tmp");
            fs::write(&p, b"ORIG_A_TWO_NAME").unwrap();
            fs::hard_link(&p, &p_iso).unwrap();
            fs::write(&c_tmp, b"INDEPENDENT_C_SINGLE_LINK").unwrap();
            let a_ino = stat_dev_ino_no_follow(&p).unwrap();
            let c_ino = stat_dev_ino_no_follow(&c_tmp).unwrap();
            let replace_iso_hook = || {
                fs::rename(&c_tmp, &p_iso).unwrap();
            };
            let res =
                recover_interrupted_iso_sibling_with_hooks(&p, &[], Some(&replace_iso_hook), None);
            assert!(
                res.is_err(),
                "R18 #2: replacing P.iso with C between fstatat(P.iso) and fstatat(P) MUST fail closed!"
            );
            assert_eq!(
                fs::read(&p_iso).unwrap(),
                b"INDEPENDENT_C_SINGLE_LINK",
                "R18 #2: independent C renamed over P.iso MUST survive untouched!"
            );
            assert_eq!(stat_dev_ino_no_follow(&p_iso).unwrap(), c_ino);
            assert_eq!(fs::read(&p).unwrap(), b"ORIG_A_TWO_NAME");
            assert_eq!(stat_dev_ino_no_follow(&p).unwrap(), a_ino);
        }

        // 3. R18 Finding #2 (Repro B): `link_and_unlink_noreplace_in_dir_fd_with_hooks` replacing
        //    `dst` with independent `C` BETWEEN `fstatat(dst)` and `fstatat(src)` MUST return
        //    `EAGAIN` and preserve BOTH `src` (`A`'s last link!) AND `dst` (`C`)!
        {
            let src = dir.join("fb-between-src");
            let dst = dir.join("fb-between-dst");
            let c_tmp = dir.join("fb-between-c");
            fs::write(&src, b"LAST_SURVIVING_A").unwrap();
            fs::write(&c_tmp, b"INDEP_C_BETWEEN_STATS").unwrap();
            let a_ino = stat_dev_ino_no_follow(&src).unwrap();
            let c_ino = stat_dev_ino_no_follow(&c_tmp).unwrap();
            let src_c = CString::new("fb-between-src").unwrap();
            let dst_c = CString::new("fb-between-dst").unwrap();
            let between_hook = || {
                fs::rename(&c_tmp, &dst).unwrap();
            };
            let err = link_and_unlink_noreplace_in_dir_fd_with_hooks(
                dir_fd.as_raw_fd(),
                &src_c,
                &dst_c,
                None,
                Some(&between_hook),
                None,
            )
            .expect_err(
                "R18 #2: replacing dst between fstatat(dst) and fstatat(src) MUST return EAGAIN!",
            );
            assert_eq!(err.raw_os_error(), Some(libc::EAGAIN));
            assert_eq!(
                fs::read(&src).unwrap(),
                b"LAST_SURVIVING_A",
                "R18 #2: src (A's last surviving link!) MUST NOT be deleted!"
            );
            assert_eq!(stat_dev_ino_no_follow(&src).unwrap(), a_ino);
            assert_eq!(fs::read(&dst).unwrap(), b"INDEP_C_BETWEEN_STATS");
            assert_eq!(stat_dev_ino_no_follow(&dst).unwrap(), c_ino);
        }

        // 4. R18 Finding #3: Interrupted two-name conflict preservation (`swap_c` and
        //    `.recovered-conflict-<tag>` sharing the same regular inode with `st_nlink == 2`)
        //    MUST recover cleanly instead of wedging permanently on `EEXIST`, while a distinct
        //    file occupying `.recovered-conflict-<tag>` STILL fails with `EEXIST`!
        {
            let dest = dir.join("conflict-dest.json");
            let swap = dir.join(".conflict-dest.json.swap-r18");
            let keep = dir.join(".conflict-dest.json.recovered-conflict-r18-tag");
            fs::write(&dest, b"OCCUPIED_DEST").unwrap();
            fs::write(&swap, b"UNEXPECTED_C_CONFLICT").unwrap();
            fs::hard_link(&swap, &keep).unwrap();
            assert_eq!(fs::symlink_metadata(&keep).unwrap().nlink(), 2);

            let out_keep = preserve_unexpected_displaced_noreplace(&dest, &swap, "r18-tag")
                .expect("R18 #3: interrupted two-name conflict preservation MUST recover cleanly!");
            assert_eq!(out_keep, keep);
            assert!(!swap.exists());
            assert_eq!(fs::read(&keep).unwrap(), b"UNEXPECTED_C_CONFLICT");
            assert_eq!(fs::symlink_metadata(&keep).unwrap().nlink(), 1);

            // Negative control: a DIFFERENT file at `.recovered-conflict-r18-tag` MUST fail EEXIST!
            let swap2 = dir.join(".conflict-dest.json.swap-r18-other");
            fs::write(&swap2, b"DIFFERENT_OBJECT").unwrap();
            assert!(
                preserve_unexpected_displaced_noreplace(&dest, &swap2, "r18-tag").is_err(),
                "R18 #3: distinct conflict file MUST NOT be overwritten or dropped!"
            );
            assert!(swap2.is_file());
            assert_eq!(fs::read(&keep).unwrap(), b"UNEXPECTED_C_CONFLICT");
        }

        // 5. R18 Finding #4: `stat_and_hash_regular_file_stable_no_follow_with_hook` MUST catch
        //    concurrent replacement of the PARENT DIRECTORY (`D -> D.old`, `D.next -> D` putting
        //    failed `B` at live `D/rollout`) during the streamed hash of `C`!
        {
            let d_live = dir.join("codex-dir-live");
            let d_old = dir.join("codex-dir-old");
            let d_next = dir.join("codex-dir-next");
            fs::create_dir_all(&d_live).unwrap();
            fs::create_dir_all(&d_next).unwrap();
            let live_file = d_live.join("rollout.jsonl");
            let next_file = d_next.join("rollout.jsonl");
            fs::write(&live_file, vec![b'C'; STREAM_BUF_BYTES * 2 + 19]).unwrap();
            fs::write(&next_file, b"FAILED_B_IN_NEW_DIR").unwrap();

            let swap_parent_dirs = || {
                fs::rename(&d_live, &d_old).unwrap();
                fs::rename(&d_next, &d_live).unwrap();
            };
            let err = stat_and_hash_regular_file_stable_no_follow_with_hook(
                &live_file,
                MAX_DRY_MASTER_BYTES,
                Some(&swap_parent_dirs),
            )
            .expect_err("R18 #4: parent-directory swap mid-hash MUST fail closed!");
            let msg = format!("{err:#}");
            assert!(
                msg.contains("parent directory") && msg.contains("replaced concurrently"),
                "unexpected parent-dir swap error: {msg}"
            );
            assert_eq!(fs::read(&live_file).unwrap(), b"FAILED_B_IN_NEW_DIR");
        }

        // 6. R18 Finding #7: Downstream `swap_back_displaced_if_dest_owned_inner` MUST NEVER chmod
        //    a shared (2-link) `0400` inode to `0700` even when `restore_mode` supplies `0700`!
        {
            let dest = dir.join("downstream-700.sh");
            let swap = dir.join(".downstream-700.sh.swap-r18");
            let ext_link = dir.join("external-shared-e.sh");
            let payload_a = b"#!/bin/sh\necho SHARED_A\n";
            let sha_a = sha256::hex_bytes(payload_a);
            fs::write(&dest, b"OWNED_B").unwrap();
            let b_ino = stat_dev_ino_no_follow(&dest).unwrap();
            let b_sha = sha256::hex_bytes(b"OWNED_B");
            fs::write(&swap, payload_a).unwrap();
            fs::hard_link(&swap, &ext_link).unwrap();
            fs::set_permissions(&swap, fs::Permissions::from_mode(0o400)).unwrap();
            let a_ino = stat_dev_ino_no_follow(&swap).unwrap();

            let out = swap_back_displaced_if_dest_owned_inner(
                &dest,
                &swap,
                Some(b_ino),
                &b_sha,
                a_ino,
                Some((sha_a.as_str(), 0o700)),
                "r18-f7",
                true,
                |_, _| Ok(()),
            )
            .unwrap();
            assert_eq!(out, SwapBackOutcome::Restored);
            assert_eq!(
                fs::symlink_metadata(&dest).unwrap().permissions().mode() & 0o777,
                0o400,
                "R18 #7: downstream swap-back MUST NOT chmod a multi-link (shared) 0400 inode to 0700!"
            );
            let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o600));
        }

        // 7. R18 Finding #8: Shared primitive `swap_back_displaced_if_dest_owned_inner` MUST FAIL
        //    CLOSED when `swap_path` and `dest` share the exact same regular inode with
        //    `st_nlink == 3` (refusing to rename `swap_path` into `.recovered-conflict-*`)!
        {
            let dest = dir.join("shared-3link-dest.jsonl");
            let swap = dir.join(".shared-3link-dest.jsonl.swap-r18");
            let ext = dir.join("shared-3link-ext.jsonl");
            fs::write(&dest, b"EDITED_3LINK_CODEX").unwrap();
            fs::hard_link(&dest, &swap).unwrap();
            fs::hard_link(&dest, &ext).unwrap();
            let shared_ino = stat_dev_ino_no_follow(&dest).unwrap();
            assert_eq!(fs::symlink_metadata(&dest).unwrap().nlink(), 3);

            let err = swap_back_displaced_if_dest_owned_inner(
                &dest,
                &swap,
                Some(shared_ino),
                &sha256::hex_bytes(b"ORIG_A"),
                shared_ino,
                None,
                "r18-f8",
                false,
                |_, _| Ok(()),
            )
            .expect_err("R18 #8: 3-link swap alias sharing dest inode MUST fail closed in shared primitive!");
            assert!(
                format!("{err:#}").contains("st_nlink != 2"),
                "unexpected #8 error: {err:#}"
            );
            assert!(swap.is_file());
            assert!(
                !dir.join(".shared-3link-dest.jsonl.recovered-conflict-r18-f8")
                    .exists(),
                "R18 #8: MUST NOT create .recovered-conflict-* while dest has st_nlink == 3!"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn r19_archive_cold_audit_closure_controls() {
        use std::ffi::CString;
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::AsRawFd;

        let dir = std::env::temp_dir().join(format!("cbrain-r19-archive-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let dir_fd = open_dir_fd_contained(&dir, None, false).unwrap();

        // 1. R19 Blocker #2A: 3-link `P`, `P.iso`, `E` (`nlink == 3`) where independent `C`
        //    replaces `P.iso` between `iso_st2` and `p_st2` (`3 -> 2` drop!) MUST fail closed
        //    inside the bracketed branch and preserve `C` completely intact!
        {
            let p = dir.join(".r19-3link-iso.swap");
            let p_iso = dir.join(".r19-3link-iso.swap.iso");
            let ext = dir.join("r19-3link-ext");
            let c_tmp = dir.join("r19-3link-c.tmp");
            fs::write(&p, b"SHARED_3LINK_A").unwrap();
            fs::hard_link(&p, &p_iso).unwrap();
            fs::hard_link(&p, &ext).unwrap();
            fs::write(&c_tmp, b"INDEP_C_OVER_3LINK_ISO").unwrap();
            let c_ino = stat_dev_ino_no_follow(&c_tmp).unwrap();
            let hook_after_iso2 = || {
                fs::rename(&c_tmp, &p_iso).unwrap();
            };
            let err =
                recover_interrupted_iso_sibling_with_hooks(&p, &[], None, Some(&hook_after_iso2))
                    .expect_err("R19 #2A: 3->2 nlink drop after iso_st2 MUST fail closed!");
            assert!(
                format!("{err:#}").contains("drifted before two-name cleanup"),
                "R19 #2A must hit bracketed drift guard (not EEXIST fallthrough): {err:#}"
            );
            assert_eq!(
                fs::read(&p_iso).unwrap(),
                b"INDEP_C_OVER_3LINK_ISO",
                "R19 #2A: independent C MUST survive untouched!"
            );
            assert_eq!(stat_dev_ino_no_follow(&p_iso).unwrap(), c_ino);
        }

        // 2. R19 Blocker #2B: 2-link `src` (`src` + `E`, `nlink == 2` -> `linkat` raises to 3)
        //    where independent `C` replaces `src` between `src_st1` and `dst_st2` (`3 -> 2` drop!)
        //    MUST return `EAGAIN` and preserve BOTH `C` at `src` AND `A` at `dst`!
        {
            let src = dir.join("r19-2link-src");
            let ext = dir.join("r19-2link-ext");
            let dst = dir.join("r19-2link-dst");
            let c_tmp = dir.join("r19-2link-c.tmp");
            fs::write(&src, b"MULTI_LINK_SRC_A").unwrap();
            fs::hard_link(&src, &ext).unwrap();
            fs::write(&c_tmp, b"INDEP_C_OVER_2LINK_SRC").unwrap();
            let c_ino = stat_dev_ino_no_follow(&c_tmp).unwrap();
            let a_ino = stat_dev_ino_no_follow(&src).unwrap();
            let src_c = CString::new("r19-2link-src").unwrap();
            let dst_c = CString::new("r19-2link-dst").unwrap();
            let hook_after_src1 = || {
                fs::rename(&c_tmp, &src).unwrap();
            };
            let err = link_and_unlink_noreplace_in_dir_fd_with_hooks(
                dir_fd.as_raw_fd(),
                &src_c,
                &dst_c,
                None,
                None,
                Some(&hook_after_src1),
            )
            .expect_err("R19 #2B: 3->2 nlink drop after src_st1 MUST return EAGAIN!");
            assert_eq!(err.raw_os_error(), Some(libc::EAGAIN));
            assert_eq!(
                fs::read(&src).unwrap(),
                b"INDEP_C_OVER_2LINK_SRC",
                "R19 #2B: independent C at src MUST survive untouched!"
            );
            assert_eq!(stat_dev_ino_no_follow(&src).unwrap(), c_ino);
            assert_eq!(stat_dev_ino_no_follow(&dst).unwrap(), a_ino);
        }

        // 3. R19 Blocker #5: `unlink_interrupted_conflict_alias_if_preserved` drops ONLY `swap`
        //    when `dest` was independently replaced by `D` and `.recovered-conflict-<tag>` holds
        //    the exact 2-link preserved `ExpectedPreimage`!
        {
            let dest = dir.join("r19-ep-dest.json");
            let swap = dir.join(".r19-ep-dest.json.swap-r19");
            let keep = dir.join(".r19-ep-dest.json.recovered-conflict-tx-r19");
            fs::write(&dest, b"INDEP_WRITER_D").unwrap();
            fs::write(&swap, b"EXPECTED_PREIMAGE_A").unwrap();
            fs::hard_link(&swap, &keep).unwrap();
            let a_ino = stat_dev_ino_no_follow(&swap).unwrap();
            assert!(
                unlink_interrupted_conflict_alias_if_preserved(&dest, &swap, "tx-r19", a_ino)
                    .unwrap(),
                "R19 #5: interrupted ExpectedPreimage conflict alias must clean up cleanly!"
            );
            assert!(!swap.exists());
            assert_eq!(fs::read(&keep).unwrap(), b"EXPECTED_PREIMAGE_A");
            assert_eq!(fs::symlink_metadata(&keep).unwrap().nlink(), 1);
            assert_eq!(fs::read(&dest).unwrap(), b"INDEP_WRITER_D");
        }

        // 4. R19 Blocker #7: `VerifyUnlinkHooks { min_links: Some(2) }` refuses to unlink a
        //    single-link (`st_nlink == 1`) file if `dest` disappeared concurrently!
        {
            let alias = dir.join(".r19-minlink.json.swap-r19");
            let payload = b"LAST_SURVIVING_LINK_A";
            fs::write(&alias, payload).unwrap();
            let ino = stat_dev_ino_no_follow(&alias).unwrap();
            let sha = sha256::hex_bytes(payload);
            let alias_c = CString::new(".r19-minlink.json.swap-r19").unwrap();
            let outcome = verify_and_unlink_regular_held_fd_inner(
                dir_fd.as_raw_fd(),
                &alias_c,
                None,
                "r19-minlink.json",
                Some(ino),
                None,
                &sha,
                MAX_DRY_MASTER_BYTES,
                2,
                VerifyUnlinkHooks {
                    min_links: Some(2),
                    ..Default::default()
                },
            )
            .unwrap();
            assert!(
                matches!(outcome, VerifyUnlinkOutcome::MismatchBeforeUnlink),
                "R19 #7: min_links=2 MUST refuse deleting a single-link file (got {outcome:?})!"
            );
            assert_eq!(fs::read(&alias).unwrap(), payload);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn r20_archive_closure_controls() {
        use std::os::unix::fs::MetadataExt;

        let dir = std::env::temp_dir().join(format!("cbrain-r20-archive-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        // 1. R20 Blocker #4 (Production staging replacement during failed WAL callback):
        //    BOTH `replace_atomic_checked_preimage_mode_with_swap_wal` AND
        //    `publish_atomic_no_replace_with_owner_and_staging_wal` MUST preserve an independent
        //    file that replaces the staging pathname during `before_replace_wal`/`before_publish`
        //    when that callback returns `Err`!
        {
            let target = dir.join("prod-replace-target.json");
            let pre = b"PREIMAGE_R20";
            fs::write(&target, pre).unwrap();
            let (pre_sha, pre_stat) =
                stat_and_hash_regular_file_no_follow(&target, MAX_DRY_MASTER_BYTES).unwrap();
            let mut captured_swap: Option<PathBuf> = None;
            let repl_bytes = b"INDEPENDENT_STAGING_REPLACEMENT_C";
            let res = replace_atomic_checked_preimage_mode_with_swap_wal(
                &target,
                b"PROPOSED_NEW_B",
                0o600,
                pre_stat,
                Some(pre_sha.as_str()),
                |_stg_id, sp| {
                    let sp = sp.expect("replace must pass staging swap path to WAL callback");
                    let tmp_c = dir.join("indep-c-staging-replace.tmp");
                    fs::write(&tmp_c, repl_bytes).unwrap();
                    fs::rename(&tmp_c, &sp).unwrap();
                    captured_swap = Some(sp);
                    Err(anyhow!("simulated WAL write failure after staging replace"))
                },
            );
            assert!(res.is_err());
            let sp = captured_swap.unwrap();
            assert_eq!(
                fs::read(&sp).unwrap(),
                repl_bytes,
                "R20 #4: failed before_replace_wal MUST NOT delete independently replaced staging file!"
            );
            assert_eq!(fs::read(&target).unwrap(), pre);

            let norepl_target = dir.join("prod-norepl-target.json");
            let mut captured_tmp: Option<PathBuf> = None;
            let res2 = publish_atomic_no_replace_with_owner_and_staging_wal(
                &norepl_target,
                b"PROPOSED_NOREPL_B",
                0o600,
                |_stg_id, tp| {
                    let tp = tp.expect("norepl publish must pass staging tmp path to WAL callback");
                    let tmp_c = dir.join("indep-c-norepl-replace.tmp");
                    fs::write(&tmp_c, repl_bytes).unwrap();
                    fs::rename(&tmp_c, &tp).unwrap();
                    captured_tmp = Some(tp);
                    Err(anyhow!(
                        "simulated WAL write failure during no-replace publish"
                    ))
                },
            );
            assert!(res2.is_err());
            let tp = captured_tmp.unwrap();
            assert_eq!(
                fs::read(&tp).unwrap(),
                repl_bytes,
                "R20 #4: failed before_publish MUST NOT delete independently replaced staging file!"
            );
            assert!(!norepl_target.exists());
        }

        // 2. R20 Blocker #5 (Interruption during secondary `.rm-swapback-*` conflict publication):
        //    If fallback preservation created `.{pfx}.recovered-conflict-{tag}-rm` via
        //    `linkat(rm -> keep_rm)` and crashed before `unlinkat(rm)`, restart reconciliation
        //    MUST unlink ONLY `rm`, keep `target` occupied by restored `A`, and preserve
        //    `.recovered-conflict-{tag}-rm` at `st_nlink == 1`!
        {
            let target = dir.join("sec-conflict.json");
            let rm_path = dir.join(".sec-conflict.json.rm-swapback-r20");
            let keep_rm = dir.join(".sec-conflict.json.recovered-conflict-tx-r20-rm");
            fs::write(&target, b"RESTORED_ORIG_A").unwrap();
            let modified_rm = b"CONCURRENTLY_MODIFIED_DETACHED_OBJECT";
            fs::write(&rm_path, modified_rm).unwrap();
            let rm_orig_ino = stat_dev_ino_no_follow(&rm_path).unwrap();
            fs::hard_link(&rm_path, &keep_rm).unwrap();
            assert_eq!(fs::symlink_metadata(&keep_rm).unwrap().nlink(), 2);

            reconcile_quarantine_unlink_with_conflict_tags(
                &target,
                &rm_path,
                rm_orig_ino,
                Some(&sha256::hex_bytes(b"ORIGINAL_EXPECTED_B")),
                &["tx-r20-rm"],
            )
            .expect("R20 #5: interrupted secondary conflict publication MUST recover cleanly!");
            assert!(!rm_path.exists());
            assert_eq!(fs::read(&target).unwrap(), b"RESTORED_ORIG_A");
            assert_eq!(fs::read(&keep_rm).unwrap(), modified_rm);
            assert_eq!(fs::symlink_metadata(&keep_rm).unwrap().nlink(), 1);
        }

        // 3. R20 Blocker #6 (Three-link same-inode guard fails closed on repeat `fstatat` `EIO`):
        //    Injecting `libc::EIO` on the repeat destination stat in `handle_same_inode_target_and_swap`
        //    MUST return `Err` and NEVER fall through to `preserve_swap_conflict()`!
        {
            let target = dir.join("three-link-eio.json");
            let swap = dir.join(".three-link-eio.json.swap-r20");
            let ext = dir.join("three-link-eio-ext.json");
            let keep = dir.join(".three-link-eio.json.recovered-conflict-r20-eio");
            fs::write(&target, b"SHARED_3LINK_CONTENT").unwrap();
            fs::hard_link(&target, &swap).unwrap();
            fs::hard_link(&target, &ext).unwrap();
            let shared_ino = stat_dev_ino_no_follow(&target).unwrap();
            assert_eq!(fs::symlink_metadata(&target).unwrap().nlink(), 3);

            let eio_err = swap_back_displaced_if_dest_owned_with_all_hooks(
                &target,
                &swap,
                Some((999, 999)),
                &sha256::hex_bytes(b"OTHER_PROPOSED_B"),
                shared_ino,
                None,
                "r20-eio",
                false,
                true,
                |_, _| Ok(()),
                None,
                Some(libc::EIO),
            )
            .expect_err("R20 #6: repeat destination fstatat EIO MUST fail closed!");
            assert!(
                format!("{eio_err:#}").contains("same-inode identity guard"),
                "unexpected error: {eio_err:#}"
            );
            assert!(
                swap.exists(),
                "R20 #6: swap alias MUST NOT be renamed into conflict copy on fstatat EIO!"
            );
            assert!(
                !keep.exists(),
                "R20 #6: conflict preservation file MUST NOT be created on fstatat EIO!"
            );

            // R21 §5 classifier fidelity: passing `Some(libc::ENOENT)` through the exact same
            // `handle_same_inode_target_and_swap` classifier returns `Ok(None)` instead of failing
            // as an EIO error, confirming `target_recheck_errno` exercises the real production branch!
            let target_e = dir.join("three-link-enoent-check.json");
            let swap_e = dir.join(".three-link-enoent-check.json.swap-r21");
            fs::write(&target_e, b"OCCUPIED_OTHER_C").unwrap();
            fs::write(&swap_e, b"SWAP_A_CONTENT").unwrap();
            let swap_e_ino = stat_dev_ino_no_follow(&swap_e).unwrap();
            let out_enoent = swap_back_displaced_if_dest_owned_with_all_hooks(
                &target_e,
                &swap_e,
                Some((999, 999)),
                &sha256::hex_bytes(b"OTHER_PROPOSED_B"),
                swap_e_ino,
                None,
                "r21-enoent",
                false,
                true,
                |_, _| Ok(()),
                None,
                Some(libc::ENOENT),
            )
            .expect("R21 §5: injected ENOENT must take the production Ok(None) branch!");
            assert_eq!(out_enoent, SwapBackOutcome::PreservedConflict);
        }

        // 4. R21 §2.4: `symlink_in_dir_fd_with_wal` AND `write_encrypted_archive_checked` MUST
        //    preserve an independently replaced staging pathname when their pre-publish callback fails!
        {
            let sym_dir = dir.join("sym-stage-r21");
            fs::create_dir_all(&sym_dir).unwrap();
            let sym_target = sym_dir.join("skill-real");
            fs::write(&sym_target, b"skill").unwrap();
            let link_path = sym_dir.join("my-skill");
            let repl_bytes = b"INDEPENDENT_REPLACED_SYMLINK_STAGING";
            let mut captured_sym_tmp: Option<PathBuf> = None;
            let sym_err = symlink_in_dir_fd_with_wal(&sym_target, &link_path, |_, _| {
                for ent in fs::read_dir(&sym_dir).unwrap().flatten() {
                    let name = ent.file_name();
                    if name.to_str().is_some_and(|s| s.starts_with(".link.tmp-")) {
                        let p = ent.path();
                        let rtmp = sym_dir.join("indep-sym-repl.tmp");
                        fs::write(&rtmp, repl_bytes).unwrap();
                        fs::rename(&rtmp, &p).unwrap();
                        captured_sym_tmp = Some(p);
                    }
                }
                Err(anyhow!(
                    "simulated WAL write failure during skill symlink publish"
                ))
            })
            .expect_err("failed before_publish must return Err");
            assert!(format!("{sym_err:#}").contains("simulated WAL write failure"));
            let sym_tmp = captured_sym_tmp.expect("must have found symlink staging entry");
            assert_eq!(
                fs::read(&sym_tmp).unwrap(),
                repl_bytes,
                "R21 §2.4: failed symlink_in_dir_fd_with_wal MUST NOT delete independently replaced staging file!"
            );
            assert!(!link_path.exists());

            // `write_encrypted_archive_checked` temp replacement during failed `pre_publish_check`:
            let arch_dir = dir.join("arch-stage-r21");
            fs::create_dir_all(&arch_dir).unwrap();
            let arch_out = arch_dir.join("test-r21.cbrain");
            let (_id, pub_r) = generate_pq_keypair();
            let enc = parse_recipient_str(&pub_r).unwrap();
            let mf = BrainManifest {
                schema: BRAIN_MANIFEST_SCHEMA.to_string(),
                pack_id: "pack-r21-stage".to_string(),
                origin_id: "origin-r21".to_string(),
                target_destination_id: None,
                created_at: "2026-12-16T12:00:00Z".to_string(),
                mode: PackMode::WithoutSnapshots,
                base_receipt_sha256: None,
                vault_generation: "gen-1".to_string(),
                sanitizer_version: SANITIZER_VERSION.to_string(),
                capture_receipt: Default::default(),
                members: Vec::new(),
                repos: Vec::new(),
                skill_links: Vec::new(),
                omissions: Vec::new(),
                reauth_checklist: Vec::new(),
            };
            let arch_repl = b"INDEPENDENT_ARCHIVE_TMP_REPLACEMENT";
            let mut captured_arch_tmp: Option<PathBuf> = None;
            let arch_err = write_encrypted_archive_checked(
                &arch_out,
                &mf,
                &BTreeMap::new(),
                &enc,
                false,
                || {
                    for ent in fs::read_dir(&arch_dir).unwrap().flatten() {
                        let name = ent.file_name();
                        if name.to_str().is_some_and(|s| s.contains(".tmp-")) {
                            let p = ent.path();
                            let rtmp = arch_dir.join("indep-arch-repl.tmp");
                            fs::write(&rtmp, arch_repl).unwrap();
                            fs::rename(&rtmp, &p).unwrap();
                            captured_arch_tmp = Some(p);
                        }
                    }
                    Err(anyhow!("simulated stability check failure"))
                },
            )
            .err()
            .expect("failed pre_publish_check must return Err");
            assert!(format!("{arch_err:#}").contains("simulated stability check failure"));
            let atmp = captured_arch_tmp.expect("must have found archive staging temp");
            assert_eq!(
                fs::read(&atmp).unwrap(),
                arch_repl,
                "R21 §2.4: failed write_encrypted_archive_checked MUST NOT delete replaced temp file!"
            );
            assert!(!arch_out.exists());
        }

        // 5. R21 §6.2: Staging replacement during a SUCCESSFUL `before_publish` /
        //    `before_replace_wal` callback MUST refuse to publish the independent file into
        //    destination (neither installing it nor reporting false staging identity)!
        {
            let target_nr = dir.join("succ-cb-norepl.json");
            let repl_bytes = b"INDEPENDENT_REPLACED_DURING_SUCCESS_CB";
            let mut cap_nr: Option<PathBuf> = None;
            let err_nr = publish_atomic_no_replace_with_owner_and_staging_wal(
                &target_nr,
                b"ORIGINAL_STAGED_B",
                0o600,
                |_stg_id, tp| {
                    let tp = tp.unwrap();
                    let rtmp = dir.join("succ-nr-repl.tmp");
                    fs::write(&rtmp, repl_bytes).unwrap();
                    fs::rename(&rtmp, &tp).unwrap();
                    cap_nr = Some(tp);
                    Ok(())
                },
            )
            .expect_err("R21 §6.2: staging replacement during Ok(()) before_publish MUST refuse to publish!");
            assert!(format!("{err_nr:#}").contains("modified or replaced concurrently"));
            assert!(
                !target_nr.exists(),
                "R21 §6.2: independent replacement MUST NOT be published into destination!"
            );
            assert_eq!(fs::read(cap_nr.unwrap()).unwrap(), repl_bytes);

            let target_ex = dir.join("succ-cb-replace.json");
            let pre_ex = b"ORIGINAL_PREIMAGE_A_R21";
            fs::write(&target_ex, pre_ex).unwrap();
            let (pre_sha, pre_stat) =
                stat_and_hash_regular_file_no_follow(&target_ex, MAX_DRY_MASTER_BYTES).unwrap();
            let mut cap_ex: Option<PathBuf> = None;
            let err_ex = replace_atomic_checked_preimage_mode_with_swap_wal(
                &target_ex,
                b"PROPOSED_STAGED_B_R21",
                0o600,
                pre_stat,
                Some(pre_sha.as_str()),
                |_stg_id, sp| {
                    let sp = sp.unwrap();
                    let rtmp = dir.join("succ-ex-repl.tmp");
                    fs::write(&rtmp, repl_bytes).unwrap();
                    fs::rename(&rtmp, &sp).unwrap();
                    cap_ex = Some(sp);
                    Ok(())
                },
            )
            .expect_err("R21 §6.2: staging replacement during Ok(()) before_replace_wal MUST refuse to exchange!");
            assert!(format!("{err_ex:#}").contains("modified or replaced concurrently"));
            assert_eq!(
                fs::read(&target_ex).unwrap(),
                pre_ex,
                "R21 §6.2: original preimage MUST remain untouched when staging was replaced!"
            );
            assert_eq!(fs::read(cap_ex.unwrap()).unwrap(), repl_bytes);
        }

        // 6. R21 §2.5: Crash IMMEDIATELY BEFORE secondary conflict preservation (modified
        //    `.rm-swapback-*`, NO `.recovered-conflict-<tag>-rm` exists yet, `target` is already
        //    occupied by restored `A`) MUST resume conflict preservation cleanly instead of
        //    wedging permanently on `EEXIST`!
        {
            let target = dir.join("sec-prepub.json");
            let rm_path = dir.join(".sec-prepub.json.rm-swapback-r21");
            let keep_rm = dir.join(".sec-prepub.json.recovered-conflict-tx-r21-rm");
            fs::write(&target, b"RESTORED_ORIG_A_PREPUB").unwrap();
            let mod_rm = b"MODIFIED_RM_BEFORE_CONFLICT_LINK";
            fs::write(&rm_path, mod_rm).unwrap();
            let rm_ino = stat_dev_ino_no_follow(&rm_path).unwrap();
            assert!(!keep_rm.exists());

            reconcile_quarantine_unlink_with_conflict_tags(
                &target,
                &rm_path,
                rm_ino,
                Some(&sha256::hex_bytes(b"ORIGINAL_EXPECTED_B_PREPUB")),
                &["tx-r21-rm"],
            )
            .expect("R21 §2.5: pre-publication crash on modified .rm-swapback-* MUST resume conflict preservation!");
            assert!(!rm_path.exists());
            assert_eq!(fs::read(&target).unwrap(), b"RESTORED_ORIG_A_PREPUB");
            assert_eq!(fs::read(&keep_rm).unwrap(), mod_rm);
            assert_eq!(fs::symlink_metadata(&keep_rm).unwrap().nlink(), 1);
        }

        // 7. R21 §2.3: Post-isolation I/O error verifying a WAL MUST restore `0o600` and preserve
        //    the WAL under a discoverable recovery name (`.jsonl`, or `.jsonl.iso` if occupied) —
        //    NEVER moving it to a randomly named `.recovered-edit-*` sibling!
        {
            use std::ffi::CString;
            use std::os::unix::fs::PermissionsExt;
            use std::os::unix::io::AsRawFd;

            let wal_dir = dir.join("wal-io-err-r21");
            fs::create_dir_all(&wal_dir).unwrap();
            let wal_name = ".constant-comp-io-err-r21.jsonl";
            let wal_path = wal_dir.join(wal_name);
            let wal_bytes = b"{\"kind\":\"committed\"}\n";
            fs::write(&wal_path, wal_bytes).unwrap();
            fs::set_permissions(&wal_path, fs::Permissions::from_mode(0o600)).unwrap();
            let wal_ino = stat_dev_ino_no_follow(&wal_path).unwrap();
            let wal_sha = sha256::hex_bytes(wal_bytes);
            let wdir_fd = open_dir_fd_contained(&wal_dir, None, false).unwrap();
            let wal_c = CString::new(wal_name).unwrap();
            let io_err = verify_and_unlink_regular_held_fd_inner(
                wdir_fd.as_raw_fd(),
                &wal_c,
                None,
                short_sibling_prefix(wal_name),
                Some(wal_ino),
                None,
                &wal_sha,
                MAX_DRY_MASTER_BYTES,
                1,
                VerifyUnlinkHooks {
                    inject_post_iso_io_err_for_test: true,
                    ..Default::default()
                },
            )
            .expect_err("R21 §2.3: post-isolation I/O error MUST propagate as Err!");
            assert!(
                format!("{io_err:#}").contains("post-isolation I/O error"),
                "unexpected R21 §2.3 error: {io_err:#}"
            );
            assert_eq!(
                fs::read(&wal_path).unwrap(),
                wal_bytes,
                "R21 §2.3: WAL MUST be restored under discoverable .jsonl pathname on post-iso I/O error!"
            );
            assert_eq!(
                fs::symlink_metadata(&wal_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600,
                "R21 §2.3: WAL MUST have writable 0o600 mode restored!"
            );
            let has_recovered_edit = fs::read_dir(&wal_dir).unwrap().flatten().any(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.contains(".recovered-edit-"))
            });
            assert!(
                !has_recovered_edit,
                "R21 §2.3: post-isolation I/O error MUST NEVER rename WAL into undiscoverable .recovered-edit-*!"
            );

            // R22 §2.3 (a): Post-isolation `fstatat` `EIO` MUST restore `0o600`, keep WAL
            // discoverable at `.jsonl`, and NEVER create `.recovered-replacement-*`!
            let fstatat_err = verify_and_unlink_regular_held_fd_inner(
                wdir_fd.as_raw_fd(),
                &wal_c,
                None,
                short_sibling_prefix(wal_name),
                Some(wal_ino),
                None,
                &wal_sha,
                MAX_DRY_MASTER_BYTES,
                1,
                VerifyUnlinkHooks {
                    inject_post_iso_fstatat_eio_for_test: true,
                    ..Default::default()
                },
            )
            .expect_err("R22 §2.3: post-isolation fstatat EIO MUST propagate as Err!");
            assert!(
                format!("{fstatat_err:#}").contains("post-isolation fstatat error"),
                "unexpected R22 §2.3 fstatat error: {fstatat_err:#}"
            );
            assert_eq!(fs::read(&wal_path).unwrap(), wal_bytes);
            assert_eq!(
                fs::symlink_metadata(&wal_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert!(
                !fs::read_dir(&wal_dir).unwrap().flatten().any(|e| {
                    e.file_name()
                        .to_str()
                        .is_some_and(|n| n.contains(".recovered-replacement-"))
                }),
                "R22 §2.3: post-isolation fstatat EIO MUST NEVER create .recovered-replacement-*!"
            );

            // R22 §2.3 (b): Post-unlink descriptor I/O error MUST propagate `Err` and NEVER
            // fabricate a spurious `.recovered-edit-*` sibling!
            let post_u_err = verify_and_unlink_regular_held_fd_inner(
                wdir_fd.as_raw_fd(),
                &wal_c,
                None,
                short_sibling_prefix(wal_name),
                Some(wal_ino),
                None,
                &wal_sha,
                MAX_DRY_MASTER_BYTES,
                1,
                VerifyUnlinkHooks {
                    inject_post_unlink_io_err_for_test: true,
                    ..Default::default()
                },
            )
            .expect_err("R22 §2.3: post-unlink descriptor I/O error MUST propagate as Err!");
            assert!(
                format!("{post_u_err:#}").contains("post-unlink I/O error"),
                "unexpected R22 §2.3 post-unlink error: {post_u_err:#}"
            );
            assert!(
                !fs::read_dir(&wal_dir).unwrap().flatten().any(|e| {
                    e.file_name()
                        .to_str()
                        .is_some_and(|n| n.contains(".recovered-edit-"))
                }),
                "R22 §2.3: post-unlink I/O error MUST NEVER publish .recovered-edit-*!"
            );

            // R22 §2.3 (c): Parent-directory swap during verified retirement MUST fail closed
            // instead of returning clean `VerifiedUnlinkStatus::Unlinked`!
            let pswap_parent_live = dir.join("wal-parent-live-r22");
            let pswap_parent_old = dir.join("wal-parent-old-r22");
            let pswap_parent_new = dir.join("wal-parent-new-r22");
            fs::create_dir_all(&pswap_parent_live).unwrap();
            fs::create_dir_all(&pswap_parent_new).unwrap();
            let pswap_wal = pswap_parent_live.join(".constant-comp-parent-swap.jsonl");
            fs::write(&pswap_wal, wal_bytes).unwrap();
            fs::set_permissions(&pswap_wal, fs::Permissions::from_mode(0o600)).unwrap();
            let pswap_ino = stat_dev_ino_no_follow(&pswap_wal).unwrap();
            let swap_parent_cb = || {
                fs::rename(&pswap_parent_live, &pswap_parent_old).unwrap();
                fs::rename(&pswap_parent_new, &pswap_parent_live).unwrap();
            };
            let pswap_err = unlink_regular_if_owned_held_fd_with_hooks(
                &pswap_wal,
                Some(pswap_ino),
                &wal_sha,
                None,
                None,
                Some(&swap_parent_cb),
            )
            .expect_err("R22 §2.3: parent directory swap during WAL retirement MUST fail closed!");
            assert!(
                format!("{pswap_err:#}").contains("parent directory")
                    && format!("{pswap_err:#}").contains("replaced concurrently"),
                "unexpected R22 §2.3 parent-swap error: {pswap_err:#}"
            );
        }

        // 8. R22 §6.2 & §2.7 & §2.5 additional closure controls:
        //    (a) Same-size in-place corruption of encrypted archive temp during `pre_publish_check`
        //        MUST be rejected for BOTH `force = false` and `force = true`!
        //    (b) Successful `symlink_in_dir_fd_with_wal` and `copy_file_atomic_no_replace_verified_0600_with_staging_wal`
        //        callbacks that replace staging MUST refuse to publish!
        //    (c) `restore_frozen_single_link_mode_if_verified` returns `AlreadyTargetModeSynced`
        //        (re-syncing an already-0700 inode after interrupted `sync_all`) and
        //        `SkippedMultiLink` on a shared `0400` inode!
        //    (d) 3-link conflict alias in `unlink_interrupted_conflict_alias_if_preserved` MUST fail
        //        closed (`Err`) instead of returning `Ok(false)`!
        {
            use std::os::unix::fs::PermissionsExt;

            // (a) Same-size in-place corruption of encrypted archive temp file:
            for force_flag in [false, true] {
                let arch_dir = dir.join(format!("arch-corrupt-r22-{force_flag}"));
                fs::create_dir_all(&arch_dir).unwrap();
                let arch_out = arch_dir.join("corrupt-test.cbrain");
                let (_id, pub_r) = generate_pq_keypair();
                let enc = parse_recipient_str(&pub_r).unwrap();
                let mf = BrainManifest {
                    schema: BRAIN_MANIFEST_SCHEMA.to_string(),
                    pack_id: format!("pack-r22-corrupt-{force_flag}"),
                    origin_id: "origin-r22".to_string(),
                    target_destination_id: None,
                    created_at: "2026-12-16T12:00:00Z".to_string(),
                    mode: PackMode::WithoutSnapshots,
                    base_receipt_sha256: None,
                    vault_generation: "gen-1".to_string(),
                    sanitizer_version: SANITIZER_VERSION.to_string(),
                    capture_receipt: Default::default(),
                    members: Vec::new(),
                    repos: Vec::new(),
                    skill_links: Vec::new(),
                    omissions: Vec::new(),
                    reauth_checklist: Vec::new(),
                };
                let corrupt_err = write_encrypted_archive_checked(
                    &arch_out,
                    &mf,
                    &BTreeMap::new(),
                    &enc,
                    force_flag,
                    || {
                        for ent in fs::read_dir(&arch_dir).unwrap().flatten() {
                            let name = ent.file_name();
                            if name.to_str().is_some_and(|s| s.starts_with(".cbrain.tmp-")) {
                                let p = ent.path();
                                // Same-size in-place 1-byte flip keeping exact dev/ino/size/nlink!
                                let mut f = fs::OpenOptions::new()
                                    .read(true)
                                    .write(true)
                                    .open(&p)
                                    .unwrap();
                                let mut b = [0u8; 1];
                                f.read_exact(&mut b).unwrap();
                                f.seek(std::io::SeekFrom::Start(0)).unwrap();
                                b[0] ^= 0xff;
                                f.write_all(&b).unwrap();
                                f.sync_all().unwrap();
                            }
                        }
                        Ok(())
                    },
                )
                .err()
                .expect("R22 §6.2: same-size in-place archive corruption MUST refuse to publish!");
                assert!(
                    format!("{corrupt_err:#}").contains("modified or replaced concurrently"),
                    "unexpected archive corruption error: {corrupt_err:#}"
                );
                assert!(!arch_out.exists());
            }

            // (b1) Successful `symlink_in_dir_fd_with_wal` callback replacing staging symlink:
            let sdir = dir.join("sym-succ-r22");
            fs::create_dir_all(&sdir).unwrap();
            let stgt = sdir.join("real-target");
            let sother = sdir.join("other-target");
            fs::write(&stgt, b"real").unwrap();
            fs::write(&sother, b"other").unwrap();
            let slink = sdir.join("pub-link");
            let serr = symlink_in_dir_fd_with_wal(&stgt, &slink, |_, _| {
                for ent in fs::read_dir(&sdir).unwrap().flatten() {
                    if ent
                        .file_name()
                        .to_str()
                        .is_some_and(|s| s.starts_with(".link.tmp-"))
                    {
                        let p = ent.path();
                        let repl = sdir.join("repl.symlink");
                        std::os::unix::fs::symlink(&sother, &repl).unwrap();
                        fs::rename(&repl, &p).unwrap();
                    }
                }
                Ok(())
            })
            .expect_err("R22 §6.2: replaced symlink staging during Ok(()) callback MUST fail!");
            assert!(format!("{serr:#}").contains("changed concurrently"));
            assert!(!slink.exists());

            // (b2) Successful `copy_file_atomic_no_replace_verified_0600_with_staging_wal` replacing staging:
            let snap_src = dir.join("snap-src-r22.json");
            let snap_dst = dir.join("snap-dst-r22.json");
            let snap_bytes = b"{\"snapshot\":\"r22\"}";
            fs::write(&snap_src, snap_bytes).unwrap();
            let snap_sha = sha256::hex_bytes(snap_bytes);
            let snap_err = copy_file_atomic_no_replace_verified_0600_with_staging_wal(
                &snap_src,
                &snap_dst,
                &snap_sha,
                |_id, tp| {
                    let tp = tp.unwrap();
                    let rtmp = dir.join("snap-repl-r22.tmp");
                    fs::write(&rtmp, b"HOSTILE_SNAPSHOT_REPLACEMENT").unwrap();
                    fs::rename(&rtmp, &tp).unwrap();
                    Ok(())
                },
            )
            .expect_err("R22 §6.2: replaced snapshot staging during Ok(()) callback MUST fail!");
            assert!(format!("{snap_err:#}").contains("modified or replaced concurrently"));
            assert!(!snap_dst.exists());

            // (c) `restore_frozen_single_link_mode_if_verified` typed outcomes:
            let mfile = dir.join("mode-sync-r22.sh");
            let mbytes = b"#!/bin/sh\necho mode-r22\n";
            fs::write(&mfile, mbytes).unwrap();
            fs::set_permissions(&mfile, fs::Permissions::from_mode(0o700)).unwrap();
            let m_ino = stat_dev_ino_no_follow(&mfile).unwrap();
            let m_sha = sha256::hex_bytes(mbytes);
            assert_eq!(
                restore_frozen_single_link_mode_if_verified(&mfile, &[(m_ino, &m_sha, 0o700)])
                    .unwrap(),
                ModeRestoreOutcome::AlreadyTargetModeSynced,
                "R22 §2.7: already-restored target mode MUST re-sync and return AlreadyTargetModeSynced!"
            );
            let mext = dir.join("mode-sync-ext-r22.sh");
            fs::hard_link(&mfile, &mext).unwrap();
            fs::set_permissions(&mfile, fs::Permissions::from_mode(0o400)).unwrap();
            assert_eq!(
                restore_frozen_single_link_mode_if_verified(&mfile, &[(m_ino, &m_sha, 0o700)])
                    .unwrap(),
                ModeRestoreOutcome::SkippedMultiLink,
                "R22 §2.7: shared 0o400 inode MUST return SkippedMultiLink without chmodding!"
            );
            let _ = fs::set_permissions(&mfile, fs::Permissions::from_mode(0o600));

            // (d) 3-link conflict alias fails closed in `unlink_interrupted_conflict_alias_if_preserved`:
            let c3_dest = dir.join("c3-conflict-r22.md");
            let c3_swap = dir.join(".c3-conflict-r22.md.swap-r22");
            let c3_keep = dir.join(".c3-conflict-r22.md.recovered-conflict-tx-r22");
            let c3_ext = dir.join("c3-conflict-ext-r22.md");
            fs::write(&c3_swap, b"SHARED_CONFLICT_3LINK").unwrap();
            fs::hard_link(&c3_swap, &c3_keep).unwrap();
            fs::hard_link(&c3_swap, &c3_ext).unwrap();
            let c3_ino = stat_dev_ino_no_follow(&c3_swap).unwrap();
            let c3_err = unlink_interrupted_conflict_alias_if_preserved(
                &c3_dest, &c3_swap, "tx-r22", c3_ino,
            )
            .expect_err(
                "R22 §2.5: 3-link conflict copy MUST fail closed instead of returning Ok(false)!",
            );
            assert!(format!("{c3_err:#}").contains("st_nlink != 2"));

            // (e) R23 §5.6: Replacing output parent directory during `write_encrypted_archive_checked`
            // `pre_publish_check` MUST fail closed instead of returning a summary for the wrong dir!
            let pswap_parent = dir.join("arch-parent-r23");
            let pswap_old = dir.join("arch-parent-r23-detached");
            fs::create_dir_all(&pswap_parent).unwrap();
            let pswap_out = pswap_parent.join("out.cbrain");
            let (_ps_id, ps_pub) = generate_pq_keypair();
            let ps_enc = parse_recipient_str(&ps_pub).unwrap();
            let ps_mf = BrainManifest {
                schema: BRAIN_MANIFEST_SCHEMA.to_string(),
                pack_id: "pack-r23-pswap".to_string(),
                origin_id: "origin-r23".to_string(),
                target_destination_id: None,
                created_at: "2026-12-16T12:00:00Z".to_string(),
                mode: PackMode::WithoutSnapshots,
                base_receipt_sha256: None,
                vault_generation: "gen-1".to_string(),
                sanitizer_version: SANITIZER_VERSION.to_string(),
                capture_receipt: Default::default(),
                members: Vec::new(),
                repos: Vec::new(),
                skill_links: Vec::new(),
                omissions: Vec::new(),
                reauth_checklist: Vec::new(),
            };
            let pswap_err = write_encrypted_archive_checked(
                &pswap_out,
                &ps_mf,
                &BTreeMap::new(),
                &ps_enc,
                false,
                || {
                    fs::rename(&pswap_parent, &pswap_old).unwrap();
                    fs::create_dir_all(&pswap_parent).unwrap();
                    Ok(())
                },
            )
            .err()
            .expect(
                "R23 §5.6: output parent replacement during pre_publish_check MUST fail closed!",
            );
            assert!(
                format!("{pswap_err:#}").contains("output parent directory"),
                "unexpected R23 §5.6 error: {pswap_err:#}"
            );

            // (f) R23 §2.4: Post-link symlink destination replacement before paired check MUST
            // fail closed (NEVER returning false `Ok(Some(staging_id))`), and
            // `unlink_owned_symlink_staging_if_present` cleans up a 2-link alias & refuses 3-link!
            let s2_dir = dir.join("sym-postlink-r23");
            fs::create_dir_all(&s2_dir).unwrap();
            let s2_tgt = s2_dir.join("target-a");
            let s2_other = s2_dir.join("target-b");
            fs::write(&s2_tgt, b"a").unwrap();
            fs::write(&s2_other, b"b").unwrap();
            let s2_link = s2_dir.join("pub-skill");
            let s2_err = symlink_in_dir_fd_with_wal_inner(
                &s2_tgt,
                &s2_link,
                |_, _| Ok(()),
                Some(&|| {
                    let repl = s2_dir.join("repl-dest-link");
                    std::os::unix::fs::symlink(&s2_other, &repl).unwrap();
                    fs::rename(&repl, &s2_link).unwrap();
                }),
            )
            .expect_err("R23 §2.4: post-link destination swap MUST fail closed, never return false Ok(Some)!");
            assert!(format!("{s2_err:#}").contains("lost paired identity"));
            // Verify leftover 2-link `.link.tmp-*` staging alias cleanup vs 3-link refusal:
            let s3_link = s2_dir.join("skill-pair");
            let s3_stage = s2_dir.join(".link.tmp-r23-pair");
            std::os::unix::fs::symlink(&s2_tgt, &s3_stage).unwrap();
            fs::hard_link(&s3_stage, &s3_link).unwrap();
            let s3_ino = stat_dev_ino_no_follow(&s3_stage).unwrap();
            let s3_ext = s2_dir.join("skill-extra-3link");
            fs::hard_link(&s3_stage, &s3_ext).unwrap();
            assert!(
                unlink_owned_symlink_staging_if_present(&s3_stage, &s3_link, s3_ino).is_err(),
                "R23 §2.4: 3-link symlink staging alias MUST fail closed!"
            );
            fs::remove_file(&s3_ext).unwrap();
            assert!(
                unlink_owned_symlink_staging_if_present(&s3_stage, &s3_link, s3_ino).unwrap(),
                "R23 §2.4: 2-link symlink staging alias MUST unlink cleanly!"
            );
            assert!(!s3_stage.exists());
            assert!(
                fs::symlink_metadata(&s3_link)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );

            // (g) R24 §3.2 / §8.2 #3: `swap_back_displaced_if_dest_owned_strict_occupied_with_wal`
            // refuses installing unexpected `C` into a vacant destination AND refuses swapping an
            // unrelated occupant `D`, while cleanly restoring `C` when `dest` holds our exact
            // staged `(staging_dev_ino, A)` (interruption immediately after `RENAME_SWAP`)!
            let sb_vac_dest = dir.join("sb-strict-vacant.jsonl");
            let sb_vac_swap = dir.join(".sb-strict-vacant.jsonl.swap-r24");
            let sb_vac_keep = dir.join(".sb-strict-vacant.jsonl.recovered-conflict-r24-vac");
            let bytes_c_vac = b"UNEXPECTED_C_VACANT_R24";
            fs::write(&sb_vac_swap, bytes_c_vac).unwrap();
            let sb_vac_ino = stat_dev_ino_no_follow(&sb_vac_swap).unwrap();
            let out_vac = swap_back_displaced_if_dest_owned_strict_occupied_with_wal(
                &sb_vac_dest,
                &sb_vac_swap,
                Some((777_001, 777_002)),
                &sha256::hex_bytes(b"STAGED_A_R24"),
                sb_vac_ino,
                None,
                "r24-vac",
                |_, _| Ok(()),
            )
            .unwrap();
            assert_eq!(out_vac, SwapBackOutcome::PreservedConflict);
            assert!(
                !sb_vac_dest.exists(),
                "R24 §3.2: strict-occupied swap-back MUST NOT install C into a vacant target!"
            );
            assert_eq!(fs::read(&sb_vac_keep).unwrap(), bytes_c_vac);

            let sb_occ_dest = dir.join("sb-strict-replaced.jsonl");
            let sb_occ_swap = dir.join(".sb-strict-replaced.jsonl.swap-r24");
            let sb_occ_keep = dir.join(".sb-strict-replaced.jsonl.recovered-conflict-r24-occ");
            fs::write(&sb_occ_dest, b"INDEPENDENT_D_R24").unwrap();
            fs::write(&sb_occ_swap, b"UNEXPECTED_C_OCC_R24").unwrap();
            let sb_occ_ino = stat_dev_ino_no_follow(&sb_occ_swap).unwrap();
            let out_occ = swap_back_displaced_if_dest_owned_strict_occupied_with_wal(
                &sb_occ_dest,
                &sb_occ_swap,
                Some((777_003, 777_004)),
                &sha256::hex_bytes(b"STAGED_A_R24"),
                sb_occ_ino,
                None,
                "r24-occ",
                |_, _| Ok(()),
            )
            .unwrap();
            assert_eq!(out_occ, SwapBackOutcome::PreservedConflict);
            assert_eq!(fs::read(&sb_occ_dest).unwrap(), b"INDEPENDENT_D_R24");
            assert_eq!(fs::read(&sb_occ_keep).unwrap(), b"UNEXPECTED_C_OCC_R24");

            let sb_ok_dest = dir.join("sb-strict-after-exchange.jsonl");
            let sb_ok_swap = dir.join(".sb-strict-after-exchange.jsonl.swap-r24");
            let staged_a_bytes = b"OUR_EXACT_STAGED_A_R24";
            let displaced_c_bytes = b"DISPLACED_C_AFTER_EXCHANGE_R24";
            fs::write(&sb_ok_dest, staged_a_bytes).unwrap();
            fs::write(&sb_ok_swap, displaced_c_bytes).unwrap();
            let staged_a_ino = stat_dev_ino_no_follow(&sb_ok_dest).unwrap();
            let displaced_c_ino = stat_dev_ino_no_follow(&sb_ok_swap).unwrap();
            let out_ok = swap_back_displaced_if_dest_owned_strict_occupied_with_wal(
                &sb_ok_dest,
                &sb_ok_swap,
                Some(staged_a_ino),
                &sha256::hex_bytes(staged_a_bytes),
                displaced_c_ino,
                None,
                "r24-ok",
                |_, _| Ok(()),
            )
            .unwrap();
            assert_eq!(out_ok, SwapBackOutcome::Restored);
            assert_eq!(fs::read(&sb_ok_dest).unwrap(), displaced_c_bytes);
            assert!(!sb_ok_swap.exists());

            // (g.4) R25 §6 #3: LIVE mutation of `dest` during occupied-target verification inside
            // `swap_back_displaced_if_dest_owned_strict_occupied_with_wal` -> preserves `C` as
            // conflict without touching the concurrent occupant `D`!
            let sb_mut_dest = dir.join("sb-mid-verify-dest-r25.jsonl");
            let sb_mut_swap = dir.join(".sb-mid-verify-dest-r25.jsonl.swap-r25");
            let sb_mut_keep = dir.join(".sb-mid-verify-dest-r25.jsonl.recovered-conflict-r25-md");
            fs::write(&sb_mut_dest, staged_a_bytes).unwrap();
            fs::write(&sb_mut_swap, displaced_c_bytes).unwrap();
            let sb_mut_a_ino = stat_dev_ino_no_follow(&sb_mut_dest).unwrap();
            let sb_mut_c_ino = stat_dev_ino_no_follow(&sb_mut_swap).unwrap();
            let sb_mut_dest_c = sb_mut_dest.clone();
            let sb_mut_tmp = dir.join("sb-mid-verify-d-tmp");
            TEST_SWAP_BACK_PRE_EXCHANGE_HOOK.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move || {
                    fs::write(&sb_mut_tmp, b"CONCURRENT_D_MID_VERIFY").unwrap();
                    fs::rename(&sb_mut_tmp, &sb_mut_dest_c).unwrap();
                }));
            });
            let out_md = swap_back_displaced_if_dest_owned_strict_occupied_with_wal(
                &sb_mut_dest,
                &sb_mut_swap,
                Some(sb_mut_a_ino),
                &sha256::hex_bytes(staged_a_bytes),
                sb_mut_c_ino,
                None,
                "r25-md",
                |_, _| Ok(()),
            )
            .unwrap();
            TEST_SWAP_BACK_PRE_EXCHANGE_HOOK.with(|cell| *cell.borrow_mut() = None);
            assert_eq!(out_md, SwapBackOutcome::PreservedConflict);
            assert_eq!(fs::read(&sb_mut_dest).unwrap(), b"CONCURRENT_D_MID_VERIFY");
            assert_eq!(fs::read(&sb_mut_keep).unwrap(), displaced_c_bytes);

            // (g.5) R25 §4.1 / §6 #3: LIVE mutation of `swap_path` during occupied-target
            // verification -> bails loudly preserving BOTH `dest` and the replacement `E` at `swap`!
            let sb_ms_dest = dir.join("sb-mid-verify-swap-r25.jsonl");
            let sb_ms_swap = dir.join(".sb-mid-verify-swap-r25.jsonl.swap-r25");
            fs::write(&sb_ms_dest, staged_a_bytes).unwrap();
            fs::write(&sb_ms_swap, displaced_c_bytes).unwrap();
            let sb_ms_a_ino = stat_dev_ino_no_follow(&sb_ms_dest).unwrap();
            let sb_ms_c_ino = stat_dev_ino_no_follow(&sb_ms_swap).unwrap();
            let sb_ms_swap_c = sb_ms_swap.clone();
            let sb_ms_tmp = dir.join("sb-mid-verify-e-tmp");
            TEST_SWAP_BACK_PRE_EXCHANGE_HOOK.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move || {
                    fs::write(&sb_ms_tmp, b"CONCURRENT_E_AT_SWAP").unwrap();
                    fs::rename(&sb_ms_tmp, &sb_ms_swap_c).unwrap();
                }));
            });
            let err_ms = swap_back_displaced_if_dest_owned_strict_occupied_with_wal(
                &sb_ms_dest,
                &sb_ms_swap,
                Some(sb_ms_a_ino),
                &sha256::hex_bytes(staged_a_bytes),
                sb_ms_c_ino,
                None,
                "r25-ms",
                |_, _| Ok(()),
            )
            .expect_err(
                "R25 §4.1: concurrent swap-source mutation before exchange MUST fail closed!",
            );
            TEST_SWAP_BACK_PRE_EXCHANGE_HOOK.with(|cell| *cell.borrow_mut() = None);
            assert!(format!("{err_ms:#}").contains("changed concurrently"));
            assert_eq!(fs::read(&sb_ms_dest).unwrap(), staged_a_bytes);
            assert_eq!(fs::read(&sb_ms_swap).unwrap(), b"CONCURRENT_E_AT_SWAP");

            // (g.6) R25 §6 #3: LIVE production `replace_atomic_checked_preimage_mode_with_swap_wal`
            // exchange where callback swaps independent `C` onto `dest` -> live exchange swaps
            // `C` into `.swap-*`, detects mismatch, and atomically restores `C` back into `dest`!
            let live_ex_dest = dir.join("live-exchange-drift-r25.jsonl");
            let live_b = b"ORIGINAL_PREIMAGE_B_FOR_EXCHANGE";
            let live_c = b"CONCURRENT_C_DURING_EXCHANGE_CALLBACK";
            fs::write(&live_ex_dest, live_b).unwrap();
            let (live_b_sha, live_b_stat) =
                stat_and_hash_regular_file_no_follow(&live_ex_dest, MAX_DRY_MASTER_BYTES).unwrap();
            let live_ex_res = replace_atomic_checked_preimage_mode_with_swap_wal(
                &live_ex_dest,
                b"STAGED_REPLACEMENT_A_EXCHANGE",
                0o600,
                live_b_stat,
                Some(&live_b_sha),
                |_, _| {
                    let t = dir.join("live-ex-c-tmp");
                    fs::write(&t, live_c).unwrap();
                    fs::rename(&t, &live_ex_dest).unwrap();
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(live_ex_res, CheckedReplaceResult::PreimageDrifted);
            assert_eq!(
                fs::read(&live_ex_dest).unwrap(),
                live_c,
                "R25 §6 #3: live exchange drift MUST atomically restore concurrent writer C!"
            );

            // (h) R24 §5.3 / §8.2 #6: Post-unlink lease-query failure (`cur_lease < 0`) and
            // nonnegative loss (`cur_lease != F_WRLCK`) MUST both fail closed on unchanged bytes
            // without creating `.recovered-edit-*`, while modified bytes STILL enter rescue!
            use std::ffi::CString;
            use std::os::unix::io::AsRawFd;
            let lease_dir = dir.join("lease-check-r24");
            fs::create_dir_all(&lease_dir).unwrap();
            let lease_dir_fd = open_dir_fd_contained(&lease_dir, None, false).unwrap();
            let lease_bytes = b"LEASE_TARGET_BYTES_R24";
            let lease_sha = sha256::hex_bytes(lease_bytes);

            // (h.1) cur_lease = -1 -> Err(F_GETLEASE), zero .recovered-edit-* siblings:
            let l1_name = ".lease1.rm-r24";
            let l1_path = lease_dir.join(l1_name);
            fs::write(&l1_path, lease_bytes).unwrap();
            let l1_ino = stat_dev_ino_no_follow(&l1_path).unwrap();
            let l1_c = CString::new(l1_name).unwrap();
            let l1_err = verify_and_unlink_regular_held_fd_inner(
                lease_dir_fd.as_raw_fd(),
                &l1_c,
                None,
                "lease1",
                Some(l1_ino),
                None,
                &lease_sha,
                MAX_DRY_MASTER_BYTES,
                1,
                VerifyUnlinkHooks {
                    skip_open_fd_check_for_test: true,
                    inject_post_unlink_lease_result_for_test: Some(-1),
                    ..Default::default()
                },
            )
            .expect_err("R24 §5.3: negative post-unlink F_GETLEASE MUST return Err!");
            assert!(format!("{l1_err:#}").contains("F_GETLEASE"));
            assert!(
                !fs::read_dir(&lease_dir)
                    .unwrap()
                    .filter_map(|e| e.ok())
                    .any(|e| e.file_name().to_string_lossy().contains(".recovered-edit-")),
                "R24 §5.3: F_GETLEASE error MUST NOT fabricate .recovered-edit-*!"
            );

            // (h.2) cur_lease = 0 (!= F_WRLCK), unchanged bytes -> Err(broken), zero rescue file:
            let l2_name = ".lease2.rm-r24";
            let l2_path = lease_dir.join(l2_name);
            fs::write(&l2_path, lease_bytes).unwrap();
            let l2_ino = stat_dev_ino_no_follow(&l2_path).unwrap();
            let l2_c = CString::new(l2_name).unwrap();
            let l2_err = verify_and_unlink_regular_held_fd_inner(
                lease_dir_fd.as_raw_fd(),
                &l2_c,
                None,
                "lease2",
                Some(l2_ino),
                None,
                &lease_sha,
                MAX_DRY_MASTER_BYTES,
                1,
                VerifyUnlinkHooks {
                    skip_open_fd_check_for_test: true,
                    inject_post_unlink_lease_result_for_test: Some(0),
                    ..Default::default()
                },
            )
            .expect_err("R24 §5.3: nonnegative lease loss (!= F_WRLCK) MUST fail closed!");
            assert!(format!("{l2_err:#}").contains("broken"));
            assert!(
                !fs::read_dir(&lease_dir)
                    .unwrap()
                    .filter_map(|e| e.ok())
                    .any(|e| e.file_name().to_string_lossy().contains(".recovered-edit-")),
                "R24 §5.3: unchanged bytes on broken lease MUST NOT fabricate .recovered-edit-*!"
            );

            // (h.3) cur_lease = 0 (!= F_WRLCK), bytes modified AFTER `unlinkat(iso_c)` and BEFORE
            // post-unlink lease/hash verification (`after_unlink_before_lease_hook` — `R25` §6.2) ->
            // post-unlink byte verification MUST rescue the edited open inode to `.recovered-edit-*`!
            let l3_name = ".lease3.rm-r24";
            let l3_path = lease_dir.join(l3_name);
            fs::write(&l3_path, lease_bytes).unwrap();
            let l3_ino = stat_dev_ino_no_follow(&l3_path).unwrap();
            let l3_writer = fs::OpenOptions::new().write(true).open(&l3_path).unwrap();
            let l3_c = CString::new(l3_name).unwrap();
            let post_unlink_edit = b"POST_UNLINK_CONCURRENT_EDIT_ON_BROKEN_LEASE";
            let l3_out = verify_and_unlink_regular_held_fd_inner(
                lease_dir_fd.as_raw_fd(),
                &l3_c,
                None,
                "lease3",
                Some(l3_ino),
                None,
                &lease_sha,
                MAX_DRY_MASTER_BYTES,
                1,
                VerifyUnlinkHooks {
                    skip_open_fd_check_for_test: true,
                    after_unlink_before_lease_hook: Some(&|| {
                        use std::io::Seek;
                        let mut w = l3_writer.try_clone().unwrap();
                        w.seek(std::io::SeekFrom::Start(0)).unwrap();
                        w.write_all(post_unlink_edit).unwrap();
                        w.sync_all().unwrap();
                    }),
                    inject_post_unlink_lease_result_for_test: Some(0),
                    ..Default::default()
                },
            )
            .expect("R24/R25 §5.3 & §6.2: post-unlink modified bytes under broken lease MUST enter post-unlink rescue!");
            match l3_out {
                VerifyUnlinkOutcome::RescuedConcurrentEdit {
                    rescued_name,
                    lease_broken,
                } => {
                    assert!(
                        lease_broken,
                        "R33 P1-03: successful edited-content rescue MUST retain lease_broken=true!"
                    );
                    assert!(
                        rescued_name.contains(".recovered-edit-"),
                        "R33 P1-03: rescued_name must report actual rescued sibling, got {rescued_name}"
                    );
                    assert_eq!(
                        fs::read(lease_dir.join(&rescued_name)).unwrap(),
                        post_unlink_edit,
                        "R25 §6.2 / R33 P1-03: post-unlink rescue file MUST contain the post-unlink edited bytes!"
                    );
                }
                other => panic!(
                    "R33 P1-03: expected RescuedConcurrentEdit with lease_broken=true, got {other:?}"
                ),
            }

            // (h.4) cur_lease = F_WRLCK, unchanged bytes -> Unlinked:
            let l4_name = ".lease4.rm-r24";
            let l4_path = lease_dir.join(l4_name);
            fs::write(&l4_path, lease_bytes).unwrap();
            let l4_ino = stat_dev_ino_no_follow(&l4_path).unwrap();
            let l4_c = CString::new(l4_name).unwrap();
            let l4_out = verify_and_unlink_regular_held_fd_inner(
                lease_dir_fd.as_raw_fd(),
                &l4_c,
                None,
                "lease4",
                Some(l4_ino),
                None,
                &lease_sha,
                MAX_DRY_MASTER_BYTES,
                1,
                VerifyUnlinkHooks {
                    skip_open_fd_check_for_test: true,
                    #[allow(clippy::unnecessary_cast)]
                    inject_post_unlink_lease_result_for_test: Some(libc::F_WRLCK as i32),
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(l4_out, VerifyUnlinkOutcome::Unlinked);

            // (i) R24 §5.4: `write_encrypted_archive_checked` with `force = true` and parent
            // replaced during `pre_publish_check` MUST fail BEFORE `renameat` so the existing
            // archive inside the detached original directory is NEVER overwritten!
            let pforce_parent = dir.join("arch-parent-force-r24");
            let pforce_old = dir.join("arch-parent-force-r24-detached");
            fs::create_dir_all(&pforce_parent).unwrap();
            let pforce_out = pforce_parent.join("out.cbrain");
            let orig_detached_bytes = b"EXISTING_ARCHIVE_IN_DETACHED_DIR_MUST_SURVIVE";
            fs::write(&pforce_out, orig_detached_bytes).unwrap();
            let pforce_err = write_encrypted_archive_checked(
                &pforce_out,
                &ps_mf,
                &BTreeMap::new(),
                &ps_enc,
                true,
                || {
                    fs::rename(&pforce_parent, &pforce_old).unwrap();
                    fs::create_dir_all(&pforce_parent).unwrap();
                    Ok(())
                },
            )
            .err()
            .expect("R24 §5.4: force publish after parent replacement MUST fail closed!");
            assert!(format!("{pforce_err:#}").contains("output parent directory"));
            assert_eq!(
                fs::read(pforce_old.join("out.cbrain")).unwrap(),
                orig_detached_bytes,
                "R24 §5.4: pre-publish parent verification MUST prevent force renameat from mutating detached original dir!"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r25_digest_only_replacement_verifies_staged_tmp_across_callback() {
        let dir = std::env::temp_dir().join(format!("cbrain-r25-digest-tmp-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("target-digest.md");
        let orig_a = b"ORIGINAL_PREIMAGE_A_R25";
        let proposed_b = b"PROPOSED_REPLACEMENT_B_R25";
        let indep_c = b"INDEPENDENT_C_REPLACED_TMP_DURING_CALLBACK";
        fs::write(&dest, orig_a).unwrap();
        let sha_a = sha256::hex_bytes(orig_a);

        // 1. Concurrent replacement of `&tmp` by independent `C` during WAL callback MUST fail
        //    closed, leaving `A` intact at `dest` AND `C` intact at `&tmp` (NEVER publishing `C`
        //    and NEVER deleting `C`!)!
        let captured_tmp = std::sync::Arc::new(std::sync::Mutex::new(None::<PathBuf>));
        let cap_c = captured_tmp.clone();
        let dir_c = dir.clone();
        TEST_DIGEST_ONLY_CALLBACK_TMP_HOOK.with(|cell| {
            *cell.borrow_mut() = Some(Box::new(move |tmp_path: &Path| {
                let c_src = dir_c.join("c-swap-src");
                fs::write(&c_src, indep_c).unwrap();
                fs::rename(&c_src, tmp_path).unwrap();
                *cap_c.lock().unwrap() = Some(tmp_path.to_path_buf());
            }));
        });
        let err = replace_atomic_checked_preimage_mode_with_swap_wal(
            &dest,
            proposed_b,
            0o600,
            None,
            Some(&sha_a),
            |_, _| Ok(()),
        )
        .expect_err("R25 §3.3: callback-replaced staged tmp MUST fail closed!");
        TEST_DIGEST_ONLY_CALLBACK_TMP_HOOK.with(|cell| *cell.borrow_mut() = None);
        assert!(format!("{err:#}").contains("R25 §3.3"));
        assert_eq!(
            fs::read(&dest).unwrap(),
            orig_a,
            "R25 §3.3: original A MUST survive untouched when staged tmp was replaced!"
        );
        let c_path = captured_tmp.lock().unwrap().clone().unwrap();
        assert_eq!(
            fs::read(&c_path).unwrap(),
            indep_c,
            "R25 §3.3: independent occupant C at tmp MUST survive untouched (never deleted)!"
        );

        // 2. R26 §3.5: Callback returning `Err` AFTER an independent `C2` replaced `&tmp` MUST
        //    keep `C2` intact (`cleanup_owned_tmp` verifies ownership before unlinking!).
        let dir2 = dir.join("cb-err");
        fs::create_dir_all(&dir2).unwrap();
        let dest2 = dir2.join("target-digest-err.md");
        fs::write(&dest2, orig_a).unwrap();
        let indep_c2 = b"INDEPENDENT_C2_ON_CALLBACK_ERR";
        let err_cb = replace_atomic_checked_preimage_mode_with_swap_wal(
            &dest2,
            proposed_b,
            0o600,
            None,
            Some(&sha_a),
            |_, _| {
                // Find the freshly created `.target-digest-err.md.tmp-*` sibling and replace it!
                let tmp_entry = fs::read_dir(&dir2)
                    .unwrap()
                    .filter_map(|e| e.ok())
                    .find(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .starts_with(".target-digest-err.md.tmp-")
                    })
                    .expect("staged digest-only temp file MUST exist during callback");
                let c2_src = dir2.join("c2-src");
                fs::write(&c2_src, indep_c2).unwrap();
                fs::rename(&c2_src, tmp_entry.path()).unwrap();
                bail!("simulated WAL callback failure (R26 §3.5)");
            },
        )
        .expect_err("WAL callback failure MUST propagate");
        assert!(format!("{err_cb:#}").contains("simulated WAL callback failure"));
        assert_eq!(fs::read(&dest2).unwrap(), orig_a);
        let surviving_c2 = fs::read_dir(&dir2)
            .unwrap()
            .filter_map(|e| e.ok())
            .find(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".target-digest-err.md.tmp-")
            })
            .expect("R26 §3.5: callback-error cleanup MUST NOT delete replaced occupant C2!");
        assert_eq!(fs::read(surviving_c2.path()).unwrap(), indep_c2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    fn r26_post_exchange_abort_displaced_wal_and_fallback_revalidation() {
        let dir = std::env::temp_dir().join(format!("cbrain-r26-arch-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        // 1. Control #3 (`R26` §6 #3): Real production interruption IMMEDIATELY AFTER `RENAME_SWAP`
        //    leaves `dest` holding `B` (`staging_id`) and `swap_path` holding displaced `A`,
        //    `before_verified_displaced_unlink` NEVER ran, and strict occupied recovery cleanly
        //    restores `A` over `B`!
        {
            let dest = dir.join("post-ex-abort.md");
            let a_bytes = b"PREIMAGE_A_POST_EX";
            let b_bytes = b"PROPOSED_B_POST_EX";
            fs::write(&dest, a_bytes).unwrap();
            let (sha_a, stat_a) =
                stat_and_hash_regular_file_no_follow(&dest, MAX_DRY_MASTER_BYTES).unwrap();
            let sha_b = sha256::hex_bytes(b_bytes);
            let mut recorded_staging_id: Option<(u64, u64)> = None;
            let mut recorded_swap_path: Option<PathBuf> = None;
            let mut verified_displaced_called = false;

            TEST_AFTER_EXCHANGE_ABORT_ONCE.set(true);
            let err = replace_atomic_checked_preimage_mode_with_swap_and_displaced_wal(
                &dest,
                b_bytes,
                0o600,
                stat_a,
                Some(&sha_a),
                |stg_id, sp| {
                    recorded_staging_id = stg_id;
                    recorded_swap_path = sp;
                    Ok(())
                },
                |_, _| {
                    verified_displaced_called = true;
                    Ok(())
                },
            )
            .expect_err(
                "R26 §6 #3: TEST_AFTER_EXCHANGE_ABORT_ONCE MUST abort right after exchange",
            );
            TEST_AFTER_EXCHANGE_ABORT_ONCE.set(false);
            assert!(format!("{err:#}").contains("R26 §6 #3"));
            assert!(
                !verified_displaced_called,
                "displaced WAL callback MUST NOT fire when exchange aborted before verification!"
            );
            let sp = recorded_swap_path.expect("before_replace_wal MUST record swap_path");
            let stg_id = recorded_staging_id.expect("before_replace_wal MUST record staging_id");
            assert_eq!(fs::read(&dest).unwrap(), b_bytes);
            assert_eq!(stat_dev_ino_no_follow(&dest), Some(stg_id));
            assert_eq!(fs::read(&sp).unwrap(), a_bytes);
            let a_id = stat_dev_ino_no_follow(&sp).unwrap();

            let out = swap_back_displaced_if_dest_owned_strict_occupied_with_wal(
                &dest,
                &sp,
                Some(stg_id),
                &sha_b,
                a_id,
                Some((&sha_a, 0o600)),
                "r26-post-ex",
                |_, _| Ok(()),
            )
            .unwrap();
            assert_eq!(out, SwapBackOutcome::Restored);
            assert_eq!(fs::read(&dest).unwrap(), a_bytes);
            assert!(!sp.exists());
        }

        // 2. R26/R27 §3.1: Clean exchange invokes `before_verified_displaced_unlink` STRICTLY AFTER
        //    verifying displaced `A` at `swap_path` and STRICTLY BEFORE unlinking `swap_path`
        //    (verified via metadata-only `stat_dev_ino_no_follow` so Linux exclusive write leases
        //    are never disturbed by opening the pathname during the callback!).
        {
            let dest = dir.join("displaced-wal-clean.md");
            let a_bytes = b"PREIMAGE_A_CLEAN_WAL";
            let b_bytes = b"PROPOSED_B_CLEAN_WAL";
            fs::write(&dest, a_bytes).unwrap();
            let (sha_a, stat_a) =
                stat_and_hash_regular_file_no_follow(&dest, MAX_DRY_MASTER_BYTES).unwrap();
            let a_ino = stat_a.map(|(d, i, _, _, _)| (d, i)).unwrap();
            let mut gate_saw_a_present = false;
            let mut gate_swap_path: Option<PathBuf> = None;
            let res = replace_atomic_checked_preimage_mode_with_swap_and_displaced_wal(
                &dest,
                b_bytes,
                0o600,
                stat_a,
                Some(&sha_a),
                |_, _| Ok(()),
                |_stg_id, sp| {
                    gate_saw_a_present = stat_dev_ino_no_follow(sp) == Some(a_ino);
                    gate_swap_path = Some(sp.to_path_buf());
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(res, CheckedReplaceResult::Replaced);
            assert!(
                gate_saw_a_present,
                "R26/R27 §3.1: before_verified_displaced_unlink MUST execute while verified A inode is STILL at swap_path!"
            );
            assert_eq!(fs::read(&dest).unwrap(), b_bytes);
            assert!(
                !gate_swap_path.unwrap().exists(),
                "verified displaced swap_path MUST be unlinked AFTER the WAL callback returns!"
            );
        }

        // 3. R27 §3.2: Live swap-back race DURING `before_verified_displaced_unlink` callback!
        //    When independent `C` replaces `swap_path` while the disposition callback runs,
        //    `verify_and_unlink_regular_held_fd_inner` detects `C` and restores `C` at `swap_path`.
        //    Because `gate_logged == true` ALREADY proved our exchange displaced genuine `A`,
        //    the outer helper MUST refuse reverse exchange (NEVER installing `C` into `dest`!),
        //    leaving genuine `B` at `dest` and `C` preserved at `swap_path`!
        {
            let dest = dir.join("displaced-wal-live-race.md");
            let a_bytes = b"PREIMAGE_A_LIVE_RACE";
            let b_bytes = b"PROPOSED_B_LIVE_RACE";
            let c_bytes = b"INDEPENDENT_C_DURING_DISPOSITION_CALLBACK";
            fs::write(&dest, a_bytes).unwrap();
            let (sha_a, stat_a) =
                stat_and_hash_regular_file_no_follow(&dest, MAX_DRY_MASTER_BYTES).unwrap();
            let mut raced_swap_path: Option<PathBuf> = None;
            let err = replace_atomic_checked_preimage_mode_with_swap_and_displaced_wal(
                &dest,
                b_bytes,
                0o600,
                stat_a,
                Some(&sha_a),
                |_, _| Ok(()),
                |_stg_id, sp| {
                    let c_src = dir.join("c-live-race-src");
                    fs::write(&c_src, c_bytes).unwrap();
                    fs::rename(&c_src, sp).unwrap();
                    raced_swap_path = Some(sp.to_path_buf());
                    Ok(())
                },
            )
            .expect_err("R27 §3.2: replacing swap_path during disposition callback MUST fail closed without reverse exchange!");
            assert!(
                format!("{err:#}").contains("R27 §3.2"),
                "expected R27 §3.2 reverse-exchange refusal, got: {err:#}"
            );
            assert_eq!(
                fs::read(&dest).unwrap(),
                b_bytes,
                "R27 §3.2: live destination MUST keep our staged replacement B (NEVER overwritten with C!)"
            );
            let sp = raced_swap_path.unwrap();
            assert_eq!(
                fs::read(&sp).unwrap(),
                c_bytes,
                "R27 §3.2: independent occupant C at swap_path MUST survive untouched!"
            );
        }

        // 4. R26/R27 §3.4: Unsupported-exchange fallback (`allow_exchange = false`) MUST revalidate
        //    `swap_c` IMMEDIATELY BEFORE fallback publication (`swap_c -> target_c`) so if
        //    `before_secondary_detach` mutates `swap_c` to independent `D`, fallback refuses
        //    publication, restores `rm_c` (`B`) back to `dest`, and preserves BOTH `B` and `D`!
        {
            let dest = dir.join("fb-revalidate.md");
            let swap = dir.join(".fb-revalidate.md.swap-r26");
            let b_bytes = b"OWNED_DEST_B_FB_REVAL";
            let orig_swap_bytes = b"ORIG_SWAP_C_FB_REVAL";
            let drifted_d_bytes = b"DRIFTED_D_MID_CALLBACK_FB_REVAL";
            fs::write(&dest, b_bytes).unwrap();
            fs::write(&swap, orig_swap_bytes).unwrap();
            let (sha_b, stat_b) =
                stat_and_hash_regular_file_no_follow(&dest, MAX_DRY_MASTER_BYTES).unwrap();
            let b_id = stat_b.map(|(d, i, _, _, _)| (d, i));
            let orig_swap_id = stat_dev_ino_no_follow(&swap).unwrap();

            let err = swap_back_displaced_if_dest_owned_with_all_hooks(
                &dest,
                &swap,
                b_id,
                &sha_b,
                orig_swap_id,
                None,
                "r26-fb-reval",
                false, // allow_exchange = false -> exercises unsupported-FS fallback!
                false, // strict occupied
                |_rm_path, _exp_id| {
                    // Mutate `swap` to a brand-new inode `D` during `before_secondary_detach`!
                    let d_src = dir.join("d-reval-src");
                    fs::write(&d_src, drifted_d_bytes).unwrap();
                    fs::rename(&d_src, &swap).unwrap();
                    Ok(())
                },
                None,
                None,
            )
            .expect_err(
                "R26 §3.4: swap_c drifting during before_secondary_detach MUST fail closed!",
            );
            assert!(
                format!("{err:#}").contains("R26/R27 §3.4"),
                "expected R26/R27 §3.4 fallback revalidation diagnostic, got: {err:#}"
            );
            assert_eq!(
                fs::read(&dest).unwrap(),
                b_bytes,
                "R26 §3.4: detached target B MUST be restored to dest when swap_c drifted!"
            );
            assert_eq!(
                fs::read(&swap).unwrap(),
                drifted_d_bytes,
                "R26 §3.4: independent occupant D at swap_c MUST survive untouched!"
            );
        }

        // 5. R27 §3.4: First vacant-destination restore MUST ALSO revalidate `swap_c` right before
        //    renaming into vacant `dest` (protecting the frozen-mode hashing/sync window)!
        {
            let dest = dir.join("first-vacant-reval.md");
            let swap = dir.join(".first-vacant-reval.md.swap-r27");
            let orig_a = b"ORIG_A_FIRST_VACANT";
            let drifted_c = b"DRIFTED_C_BEFORE_FIRST_VACANT";
            fs::write(&swap, orig_a).unwrap();
            let orig_swap_id = stat_dev_ino_no_follow(&swap).unwrap();
            let swap_clone = swap.clone();
            let dir_clone = dir.clone();
            TEST_SWAP_BACK_PRE_VACANT_HOOK.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move || {
                    let c_src = dir_clone.join("c-first-vacant-src");
                    fs::write(&c_src, drifted_c).unwrap();
                    fs::rename(&c_src, &swap_clone).unwrap();
                }));
            });
            let err = swap_back_displaced_if_dest_owned_with_all_hooks(
                &dest,
                &swap,
                None,
                &sha256::hex_bytes(b"UNUSED_B"),
                orig_swap_id,
                None,
                "r27-first-vac",
                true,
                true, // allow_vacant_dest = true -> enters first vacant-destination branch!
                |_, _| Ok(()),
                None,
                None,
            )
            .expect_err("R27 §3.4: swap_c drifting before first vacant restore MUST fail closed!");
            TEST_SWAP_BACK_PRE_VACANT_HOOK.with(|cell| *cell.borrow_mut() = None);
            assert!(
                format!("{err:#}").contains("R27 §3.4"),
                "expected R27 §3.4 first-vacant diagnostic, got: {err:#}"
            );
            assert!(
                !dest.exists(),
                "R27 §3.4: drifted occupant C MUST NOT be published into vacant dest!"
            );
            assert_eq!(fs::read(&swap).unwrap(), drifted_c);
        }

        // 6. R28 P0-03: Late contention (`BusyRetryable`) AFTER `before_verified_displaced_unlink`
        //    has run MUST NEVER reach reverse exchange in EITHER primary replacement OR recovery!
        {
            // (a) Primary replacement helper:
            let dest = dir.join("r28-primary-late-busy.md");
            let orig_a = b"ORIG_A_LATE_BUSY_PRIMARY";
            let prop_b = b"PROP_B_LATE_BUSY_PRIMARY";
            fs::write(&dest, orig_a).unwrap();
            let (orig_sha, orig_stat) =
                stat_and_hash_regular_file_no_follow(&dest, MAX_DRY_MASTER_BYTES).unwrap();
            let recorded_swap = std::cell::RefCell::new(None::<PathBuf>);
            let err = replace_atomic_checked_preimage_mode_with_swap_and_displaced_wal(
                &dest,
                prop_b,
                0o600,
                orig_stat,
                Some(&orig_sha),
                |_, sp| {
                    *recorded_swap.borrow_mut() = sp;
                    Ok(())
                },
                |_, _| {
                    TEST_LATE_CONTENTION_AFTER_ISO_ONCE.set(true);
                    Ok(())
                },
            )
            .expect_err("R28 P0-03: post-disposition late contention MUST fail closed without reverse exchange!");
            TEST_LATE_CONTENTION_AFTER_ISO_ONCE.set(false);
            assert!(
                format!("{err:#}").contains("R28 P0-03"),
                "expected R28 P0-03 primary late-contention diagnostic, got: {err:#}"
            );
            assert_eq!(
                fs::read(&dest).unwrap(),
                prop_b,
                "R28 P0-03: replacement B MUST stay installed at dest (no reverse exchange!)"
            );
            let sp = recorded_swap.into_inner().expect("swap path recorded");
            assert_eq!(
                fs::read(&sp).unwrap(),
                orig_a,
                "R28 P0-03: displaced preimage A MUST remain preserved at swap_path!"
            );

            // (b) Recovery swap-back helper:
            let rdest = dir.join("r28-rec-late-busy.md");
            let rswap = dir.join(".r28-rec-late-busy.md.swap-r28");
            let rec_a = b"ORIG_A_LATE_BUSY_RECOVERY";
            let rec_b = b"FAILED_B_LATE_BUSY_RECOVERY";
            fs::write(&rdest, rec_b).unwrap();
            fs::write(&rswap, rec_a).unwrap();
            let b_id = stat_dev_ino_no_follow(&rdest).unwrap();
            let a_id = stat_dev_ino_no_follow(&rswap).unwrap();
            let rerr = swap_back_displaced_if_dest_owned_with_wal_and_disposition(
                &rdest,
                &rswap,
                Some(b_id),
                &sha256::hex_bytes(rec_b),
                a_id,
                Some(&sha256::hex_bytes(rec_a)),
                Some((&sha256::hex_bytes(rec_a), 0o600)),
                "r28-rec-busy",
                |_, _, _| Ok(()),
                || {
                    TEST_LATE_CONTENTION_AFTER_ISO_ONCE.set(true);
                    Ok(())
                },
            )
            .expect_err("R28 P0-03: recovery post-disposition late contention MUST fail closed!");
            TEST_LATE_CONTENTION_AFTER_ISO_ONCE.set(false);
            assert!(
                format!("{rerr:#}").contains("R28 P0-03"),
                "expected R28 P0-03 recovery late-contention diagnostic, got: {rerr:#}"
            );
            assert_eq!(
                fs::read(&rdest).unwrap(),
                rec_a,
                "R28 P0-03: restored A MUST stay at dest (no reverse exchange!)"
            );
            assert_eq!(
                fs::read(&rswap).unwrap(),
                rec_b,
                "R28 P0-03: displaced B MUST remain preserved at swap_path!"
            );
        }

        // 7. R28 P0-01 & P0-02: Vacant-destination restore AND same-inode hard-link alias cleanup
        //    MUST invoke `before_verified_displaced_unlink` STRICTLY BEFORE vacating `swap_path`!
        {
            let vdest = dir.join("r28-vacant-order.md");
            let vswap = dir.join(".r28-vacant-order.md.swap-r28");
            let va = b"VACANT_A_BEFORE_DISPOSITION_R28";
            fs::write(&vswap, va).unwrap();
            let va_id = stat_dev_ino_no_follow(&vswap).unwrap();
            let mut saw_swap_present_during_cb = false;
            let out = swap_back_displaced_if_dest_owned_with_wal_and_disposition(
                &vdest,
                &vswap,
                None,
                &sha256::hex_bytes(b"UNUSED_B"),
                va_id,
                Some(&sha256::hex_bytes(va)),
                Some((&sha256::hex_bytes(va), 0o600)),
                "r28-vac-ord",
                |_, _, _| Ok(()),
                || {
                    saw_swap_present_during_cb =
                        stat_dev_ino_no_follow(&vswap) == Some(va_id) && !vdest.exists();
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(out, SwapBackOutcome::Restored);
            assert!(
                saw_swap_present_during_cb,
                "R28 P0-01: disposition callback MUST run strictly BEFORE vacant rename vacates swap_path!"
            );
            assert_eq!(fs::read(&vdest).unwrap(), va);
            assert!(!vswap.exists());

            // Same-inode hard-link alias cleanup ordering:
            let hdest = dir.join("r28-sameino-order.md");
            let hswap = dir.join(".r28-sameino-order.md.swap-r28");
            let ha = b"SAMEINO_A_BEFORE_DISPOSITION_R28";
            fs::write(&hdest, ha).unwrap();
            fs::hard_link(&hdest, &hswap).unwrap();
            let ha_id = stat_dev_ino_no_follow(&hswap).unwrap();
            let mut saw_alias_present_during_cb = false;
            let hout = swap_back_displaced_if_dest_owned_with_wal_and_disposition(
                &hdest,
                &hswap,
                None,
                &sha256::hex_bytes(b"UNUSED_B"),
                ha_id,
                Some(&sha256::hex_bytes(ha)),
                Some((&sha256::hex_bytes(ha), 0o600)),
                "r28-sameino-ord",
                |_, _, _| Ok(()),
                || {
                    saw_alias_present_during_cb = stat_dev_ino_no_follow(&hswap) == Some(ha_id);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(hout, SwapBackOutcome::Restored);
            assert!(
                saw_alias_present_during_cb,
                "R28 P0-02: disposition callback MUST run strictly BEFORE unlinking same-inode alias!"
            );
            assert_eq!(fs::read(&hdest).unwrap(), ha);
            assert!(!hswap.exists());
        }

        // 8. R28 P1-01: Same-inode IN-PLACE content drift on recovery source MUST be rejected
        //    AND simultaneous detached-target restore failure + dir-fsync failure MUST preserve
        //    BOTH error diagnostics!
        {
            let dest = dir.join("r28-sameino-drift.md");
            let swap = dir.join(".r28-sameino-drift.md.swap-r28");
            let orig_a = b"ORIG_A_SAME_INODE_DRIFT_R28";
            let mutated_a = b"MUTATED_IN_PLACE_SAME_INODE";
            let cur_b = b"CUR_B_SAME_INODE_DRIFT_R28";
            fs::write(&dest, cur_b).unwrap();
            fs::write(&swap, orig_a).unwrap();
            let b_id = stat_dev_ino_no_follow(&dest).unwrap();
            let a_id = stat_dev_ino_no_follow(&swap).unwrap();
            let swap_for_cb = swap.clone();
            let err = swap_back_displaced_if_dest_owned_with_all_hooks_and_disposition(
                &dest,
                &swap,
                Some(b_id),
                &sha256::hex_bytes(cur_b),
                a_id,
                Some(&sha256::hex_bytes(orig_a)),
                Some((&sha256::hex_bytes(orig_a), 0o600)),
                "r28-sameino-drift",
                false, // force unsupported-FS fallback
                true,
                |_, _, phase| {
                    if phase == QuarantineDetachPhase::BeforeDetach {
                        // Mutate `swap` IN PLACE preserving `(dev, ino)`!
                        fs::write(&swap_for_cb, mutated_a).unwrap();
                        assert_eq!(stat_dev_ino_no_follow(&swap_for_cb), Some(a_id));
                    }
                    Ok(())
                },
                || Ok(()),
                None,
                None,
            )
            .expect_err(
                "R28 P1-01: same-inode in-place edit MUST be rejected before fallback publish!",
            );
            assert!(
                format!("{err:#}").contains("R28 P1-01"),
                "expected R28 P1-01 diagnostic, got: {err:#}"
            );
            assert_eq!(
                fs::read(&dest).unwrap(),
                cur_b,
                "R28 P1-01: detached B MUST be restored to dest when swap drifted in place!"
            );

            // Compound error preservation: occupy `dest` after detach so `rm_c -> dest` fails AND
            // inject `TEST_FSYNC_DIR_FAIL_ONCE` so BOTH errors occur simultaneously!
            let cdest = dir.join("r28-compound-err.md");
            let cswap = dir.join(".r28-compound-err.md.swap-r28");
            fs::write(&cdest, cur_b).unwrap();
            fs::write(&cswap, orig_a).unwrap();
            let cb_id = stat_dev_ino_no_follow(&cdest).unwrap();
            let ca_id = stat_dev_ino_no_follow(&cswap).unwrap();
            let cdest_cb = cdest.clone();
            let cerr = swap_back_displaced_if_dest_owned_with_all_hooks_and_disposition(
                &cdest,
                &cswap,
                Some(cb_id),
                &sha256::hex_bytes(cur_b),
                ca_id,
                Some(&sha256::hex_bytes(orig_a)),
                Some((&sha256::hex_bytes(orig_a), 0o600)),
                "r28-compound",
                false,
                true,
                |_, _, _| Ok(()),
                || {
                    // Occupy `cdest` after `rm_c` detached it, fail disposition + fail dir fsync!
                    fs::write(&cdest_cb, b"OCCUPANT_D_BLOCKS_RESTORE").unwrap();
                    TEST_FSYNC_DIR_FAIL_ONCE.set(true);
                    bail!("injected disposition error");
                },
                None,
                None,
            )
            .expect_err("R28 P1-01: compound restore + sync failure MUST fail loudly!");
            TEST_FSYNC_DIR_FAIL_ONCE.set(false);
            let cerr_msg = format!("{cerr:#}");
            assert!(
                cerr_msg.contains("failed to restore detached target")
                    && cerr_msg.contains("failed syncing parent dir"),
                "R28 P1-01: BOTH restoration error AND directory-sync error MUST be preserved, got: {cerr_msg}"
            );
        }

        // 9. R28 P1-02: Uppercase hex `revision_sha256` passes `validate_manifest`,
        //    `write_encrypted_archive`, AND `read_and_stage_archive` end-to-end!
        {
            let payload_bytes = b"UPPERCASE_HEX_ARCHIVE_MEMBER_R28\n";
            let upper_sha = sha256::hex_bytes(payload_bytes).to_ascii_uppercase();
            let manifest = BrainManifest {
                schema: BRAIN_MANIFEST_SCHEMA.to_string(),
                pack_id: "p-r28-upper".to_string(),
                origin_id: "orig-r28".to_string(),
                created_at: "2026-12-17T00:00:00Z".to_string(),
                mode: PackMode::Full,
                base_receipt_sha256: None,
                target_destination_id: None,
                vault_generation: "gen-1".to_string(),
                sanitizer_version: "v1".to_string(),
                capture_receipt: CaptureReceiptSummary::default(),
                repos: Vec::new(),
                members: vec![ArchiveMember {
                    artifact_id: "core:upper-r28".to_string(),
                    kind: MemberKind::ConstantDryMaster,
                    tier: ArchiveTier::Core,
                    scope: ScopeKind::Global,
                    scope_id: "global".to_string(),
                    logical_path: "conv-upper/ch1.json".to_string(),
                    revision_sha256: upper_sha.clone(),
                    base_revision_sha256: None,
                    plaintext_bytes: payload_bytes.len() as u64,
                    disposition: MemberDisposition::Included,
                    meta: BTreeMap::new(),
                }],
                skill_links: Vec::new(),
                omissions: Vec::new(),
                reauth_checklist: Vec::new(),
            };
            validate_manifest(&manifest).expect("uppercase hex SHA must validate in manifest");
            let mut payloads = BTreeMap::new();
            payloads.insert(
                "core:upper-r28".to_string(),
                MemberPayloadSource::Bytes(payload_bytes.to_vec()),
            );
            let out_arch = dir.join("r28-upper.cbrain");
            let enc = EncryptTarget::Passphrase {
                passphrase: "r28-upper-pass".to_string().into(),
                work_factor: 10,
            };
            let dec = DecryptKey::Passphrase {
                passphrase: "r28-upper-pass".to_string().into(),
                max_work_factor: 15,
            };
            write_encrypted_archive(&out_arch, &manifest, &payloads, &enc, true).expect(
                "R28 P1-02: write_encrypted_archive must accept uppercase manifest digest!",
            );
            let staged = read_and_stage_archive(&out_arch, &dec, &dir.join("r28-upper-stage"))
                .expect("R28 P1-02: read_and_stage_archive must accept uppercase manifest digest!");
            assert_eq!(
                fs::read(staged.staged_files.get("core:upper-r28").unwrap()).unwrap(),
                payload_bytes
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn r29_archive_audit_closure_controls() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "constant-r29-archive-closure-{}-{nanos}",
            std::process::id(),
        ));
        fs::create_dir_all(&dir).unwrap();

        // 1. R29 Control #1 (P0-B): Vacant `EEXIST` after disposition MUST NOT fall through into
        //    occupied `RENAME_SWAP`! Inject distinct-inode occupant `C` at `dest` inside
        //    `before_verified_displaced_unlink` and assert immediate fail-closed bail preserving
        //    BOTH `C` at `dest` and `A` at `swap`!
        {
            let dest = dir.join("r29-vacant-eexist.md");
            let swap = dir.join(".r29-vacant-eexist.md.swap-r29");
            let a_bytes = b"VACANT_RESTORE_A_R29_P0B";
            let c_bytes = b"INDEPENDENT_OCCUPANT_C_R29_P0B";
            fs::write(&swap, a_bytes).unwrap();
            let a_id = stat_dev_ino_no_follow(&swap).unwrap();
            let dest_for_cb = dest.clone();
            let err = swap_back_displaced_if_dest_owned_with_wal_and_disposition(
                &dest,
                &swap,
                None,
                &sha256::hex_bytes(b"UNUSED_B"),
                a_id,
                Some(&sha256::hex_bytes(a_bytes)),
                Some((&sha256::hex_bytes(a_bytes), 0o600)),
                "r29-p0b",
                |_, _, _| Ok(()),
                || {
                    fs::write(&dest_for_cb, c_bytes).unwrap();
                    Ok(())
                },
            )
            .expect_err("R29 P0-B: distinct-inode EEXIST after vacant disposition MUST bail!");
            assert!(
                format!("{err:#}").contains("R29 P0-B"),
                "expected R29 P0-B diagnostic, got: {err:#}"
            );
            assert_eq!(
                fs::read(&dest).unwrap(),
                c_bytes,
                "R29 P0-B: independent occupant C MUST remain intact at dest!"
            );
            assert_eq!(
                fs::read(&swap).unwrap(),
                a_bytes,
                "R29 P0-B: A MUST remain intact at swap (no fallthrough into RENAME_SWAP)!"
            );
        }

        // 2. R29 Control #2a (P0-A): Disposition-gated same-inode alias unlink & conflict
        //    preservation MUST invoke disposition STRICTLY BEFORE mutating the namespace AND
        //    revalidate identity after the callback (rejecting concurrent drift!).
        {
            // (a) Same-inode alias helper: ordering + drift rejection
            let dest = dir.join("r29-alias-gate.md");
            let alias = dir.join(".r29-alias-gate.md.swap-r29");
            let data = b"SHARED_ALIAS_DATA_R29_P0A";
            fs::write(&dest, data).unwrap();
            fs::hard_link(&dest, &alias).unwrap();
            let shared_id = stat_dev_ino_no_follow(&alias).unwrap();
            let mut saw_before_unlink = false;
            let removed = unlink_same_inode_private_alias_if_nlink2_with_disposition(
                &alias,
                &dest,
                Some(shared_id),
                || {
                    saw_before_unlink = stat_dev_ino_no_follow(&alias) == Some(shared_id);
                    Ok(())
                },
            )
            .unwrap();
            assert!(removed);
            assert!(
                saw_before_unlink,
                "R29 P0-A: disposition callback MUST run strictly BEFORE same-inode alias unlink!"
            );
            assert!(!alias.exists());
            assert_eq!(fs::read(&dest).unwrap(), data);

            // Drift during disposition callback -> fail closed preserving BOTH!
            let dest_d = dir.join("r29-alias-drift.md");
            let alias_d = dir.join(".r29-alias-drift.md.swap-r29");
            fs::write(&dest_d, data).unwrap();
            fs::hard_link(&dest_d, &alias_d).unwrap();
            let drift_id = stat_dev_ino_no_follow(&alias_d).unwrap();
            let alias_for_cb = alias_d.clone();
            let derr = unlink_same_inode_private_alias_if_nlink2_with_disposition(
                &alias_d,
                &dest_d,
                Some(drift_id),
                || {
                    let replacement = dir.join("r29-alias-repl-tmp");
                    fs::write(&replacement, b"REPLACED_DURING_DISPOSITION_CB").unwrap();
                    fs::rename(&replacement, &alias_for_cb).unwrap();
                    Ok(())
                },
            )
            .expect_err("R29 P0-A: concurrent alias drift during disposition callback MUST bail!");
            assert!(format!("{derr:#}").contains("R29 P0-A"));
            assert_eq!(
                fs::read(&alias_d).unwrap(),
                b"REPLACED_DURING_DISPOSITION_CB",
                "R29 P0-A: replaced alias MUST NOT be unlinked!"
            );

            // (b) Conflict preservation helper: ordering + drift rejection
            let cdest = dir.join("r29-conf-gate.md");
            let cswap = dir.join(".r29-conf-gate.md.swap-r29");
            let cdata = b"CONFLICT_PRESERVE_DATA_R29_P0A";
            fs::write(&cdest, b"DEST_STAYS").unwrap();
            fs::write(&cswap, cdata).unwrap();
            let cid = stat_dev_ino_no_follow(&cswap).unwrap();
            let mut saw_swap_before_preserve = false;
            let kept = preserve_unexpected_displaced_noreplace_with_disposition(
                &cdest,
                &cswap,
                "r29-conf-tag",
                Some(cid),
                || {
                    saw_swap_before_preserve = stat_dev_ino_no_follow(&cswap) == Some(cid);
                    Ok(())
                },
            )
            .unwrap();
            assert!(
                saw_swap_before_preserve,
                "R29 P0-A: disposition callback MUST run strictly BEFORE conflict preservation rename!"
            );
            assert!(!cswap.exists());
            assert_eq!(fs::read(&kept).unwrap(), cdata);

            // Drift during conflict-preservation callback -> fail closed preserving BOTH!
            let cswap_d = dir.join(".r29-conf-gate.md.swap-r29-drift");
            fs::write(&cswap_d, cdata).unwrap();
            let cdid = stat_dev_ino_no_follow(&cswap_d).unwrap();
            let cswap_cb = cswap_d.clone();
            let cerr = preserve_unexpected_displaced_noreplace_with_disposition(
                &cdest,
                &cswap_d,
                "r29-conf-drift",
                Some(cdid),
                || {
                    let repl = dir.join("r29-conf-repl-tmp");
                    fs::write(&repl, b"DRIFTED_CONFLICT_SWAP").unwrap();
                    fs::rename(&repl, &cswap_cb).unwrap();
                    Ok(())
                },
            )
            .expect_err("R29 P0-A: concurrent swap drift before conflict preservation MUST bail!");
            assert!(format!("{cerr:#}").contains("R29 P0-A"));
            assert_eq!(fs::read(&cswap_d).unwrap(), b"DRIFTED_CONFLICT_SWAP");
        }

        // 3. R29 Control #5 (P1-B + Additional P0):
        //    (a) Verification error AFTER secondary detachment MUST restore detached `B -> dest`;
        //    (b) Simultaneous detached-target restoration failure + dir-fsync failure on a
        //        post-detach verification error MUST preserve BOTH diagnostics;
        //    (c) Non-replacing secondary detach MUST refuse to overwrite an independent occupant
        //        appearing at `rm_path` during `before_secondary_detach`!
        {
            let cur_b = b"CUR_B_VERIFY_ERR_R29_P1B";
            let orig_a = b"ORIG_A_VERIFY_ERR_R29_P1B";

            // (a) Post-detach verification Err (sparse growth > MAX_DRY_MASTER_BYTES) restores B!
            let dest = dir.join("r29-verr-restore.md");
            let swap = dir.join(".r29-verr-restore.md.swap-r29");
            fs::write(&dest, cur_b).unwrap();
            fs::write(&swap, orig_a).unwrap();
            let b_id = stat_dev_ino_no_follow(&dest).unwrap();
            let a_id = stat_dev_ino_no_follow(&swap).unwrap();
            let swap_cb = swap.clone();
            let mut captured_rm: Option<PathBuf> = None;
            let err = swap_back_displaced_if_dest_owned_with_all_hooks_and_disposition(
                &dest,
                &swap,
                Some(b_id),
                &sha256::hex_bytes(cur_b),
                a_id,
                Some(&sha256::hex_bytes(orig_a)),
                None,
                "r29-verr-a",
                false, // force unsupported-FS secondary-detach fallback
                true,
                |rm_p, _, phase| {
                    if phase == QuarantineDetachPhase::BeforeDetach {
                        captured_rm = Some(rm_p.to_path_buf());
                        // Sparse-extend `swap` past `MAX_DRY_MASTER_BYTES` on the SAME inode so
                        // `swap_still_matches()` returns a real `Err` AFTER `rm_p` detaches `dest`!
                        fs::OpenOptions::new()
                            .write(true)
                            .open(&swap_cb)
                            .unwrap()
                            .set_len(MAX_DRY_MASTER_BYTES + 1)
                            .unwrap();
                    }
                    Ok(())
                },
                || Ok(()),
                None,
                None,
            )
            .expect_err("R29 P1-B: post-detach verification Err MUST fail loudly!");
            assert!(
                format!("{err:#}").contains("R29 P1-B"),
                "expected R29 P1-B diagnostic, got: {err:#}"
            );
            assert_eq!(
                fs::read(&dest).unwrap(),
                cur_b,
                "R29 P1-B: detached B MUST be restored to dest on verification Err!"
            );
            assert!(
                !captured_rm.as_ref().unwrap().exists(),
                "R29 P1-B: detached rm_path must be moved back to dest!"
            );

            // (b) Simultaneous restore failure + dir-fsync failure on post-detach verification Err!
            let dest2 = dir.join("r29-verr-compound.md");
            let swap2 = dir.join(".r29-verr-compound.md.swap-r29");
            fs::write(&dest2, cur_b).unwrap();
            fs::write(&swap2, orig_a).unwrap();
            let b2_id = stat_dev_ino_no_follow(&dest2).unwrap();
            let a2_id = stat_dev_ino_no_follow(&swap2).unwrap();
            let swap2_cb = swap2.clone();
            let dest2_cb = dest2.clone();
            let err2 = swap_back_displaced_if_dest_owned_with_all_hooks_and_disposition(
                &dest2,
                &swap2,
                Some(b2_id),
                &sha256::hex_bytes(cur_b),
                a2_id,
                Some(&sha256::hex_bytes(orig_a)),
                None,
                "r29-verr-b",
                false,
                true,
                |_, _, _| {
                    // Cause verification Err AND occupy `dest2` via pre-detach swap? Wait: we
                    // occupy `dest2` in `before_verified_displaced_unlink`? No, `swap_still_matches`
                    // runs BEFORE `before_verified_displaced_unlink`! To block restore after
                    // `rm_c` detaches `dest2`, trigger verification Err inside `swap_still_matches`
                    // AFTER `dest2` is reoccupied by verifying `TEST_FSYNC_DIR_FAIL_ONCE` on
                    // `swap_still_matches` failing when `rm_c` fails? Wait: `before_secondary_detach`
                    // runs BEFORE `atomic_rename_noreplace(dest2 -> rm_c)`, so `dest2` MUST stay `B`
                    // during `before_secondary_detach`! Instead trigger `Err` on `before_verified_displaced_unlink`
                    // OR make `swap_still_matches` pass first then occupy `dest2` and sparse-grow
                    // `swap2` INSIDE `before_verified_displaced_unlink` (line 9667 runs `swap_still_matches()`
                    // AGAIN right after `before_verified_displaced_unlink`!)!
                    let _ = &swap2_cb;
                    let _ = &dest2_cb;
                    Ok(())
                },
                || {
                    // Runs AFTER `dest2` has been detached to `rm_c` and BEFORE the second
                    // `swap_still_matches()` at line 9667! Occupy `dest2`, grow `swap2` past
                    // `MAX_DRY_MASTER_BYTES`, AND inject `TEST_FSYNC_DIR_FAIL_ONCE`!
                    fs::write(&dest2_cb, b"OCCUPANT_D_BLOCKS_RESTORE_R29").unwrap();
                    fs::OpenOptions::new()
                        .write(true)
                        .open(&swap2_cb)
                        .unwrap()
                        .set_len(MAX_DRY_MASTER_BYTES + 1)
                        .unwrap();
                    TEST_FSYNC_DIR_FAIL_ONCE.set(true);
                    Ok(())
                },
                None,
                None,
            )
            .expect_err("R29 P1-B: compound verification Err + restore Err + sync Err MUST bail!");
            TEST_FSYNC_DIR_FAIL_ONCE.set(false);
            let err2_msg = format!("{err2:#}");
            assert!(
                err2_msg.contains("R29 P1-B")
                    && err2_msg.contains("failed to restore detached target")
                    && err2_msg.contains("failed syncing parent dir"),
                "R29 P1-B: MUST preserve verification Err + restore Err + sync Err, got: {err2_msg}"
            );

            // (c) Non-replacing secondary detach MUST NOT overwrite independent occupant at `rm_path`!
            let dest3 = dir.join("r29-sec-noreplace.md");
            let swap3 = dir.join(".r29-sec-noreplace.md.swap-r29");
            let occ_bytes = b"INDEPENDENT_RM_OCCUPANT_R29";
            fs::write(&dest3, cur_b).unwrap();
            fs::write(&swap3, orig_a).unwrap();
            let b3_id = stat_dev_ino_no_follow(&dest3).unwrap();
            let a3_id = stat_dev_ino_no_follow(&swap3).unwrap();
            let mut occ_path: Option<PathBuf> = None;
            let err3 = swap_back_displaced_if_dest_owned_with_all_hooks_and_disposition(
                &dest3,
                &swap3,
                Some(b3_id),
                &sha256::hex_bytes(cur_b),
                a3_id,
                Some(&sha256::hex_bytes(orig_a)),
                None,
                "r29-sec-nr",
                false,
                true,
                |rm_p, _, phase| {
                    if phase == QuarantineDetachPhase::BeforeDetach {
                        occ_path = Some(rm_p.to_path_buf());
                        fs::write(rm_p, occ_bytes).unwrap();
                    }
                    Ok(())
                },
                || Ok(()),
                None,
                None,
            )
            .expect_err(
                "R29 Additional P0: secondary detach MUST fail closed on occupied rm_path!",
            );
            assert!(
                format!("{err3:#}").contains("non-replacing"),
                "expected non-replacing secondary detach error, got: {err3:#}"
            );
            assert_eq!(
                fs::read(occ_path.as_ref().unwrap()).unwrap(),
                occ_bytes,
                "R29 Additional P0: independent occupant at rm_path MUST NOT be overwritten!"
            );
            assert_eq!(fs::read(&dest3).unwrap(), cur_b);
            assert_eq!(fs::read(&swap3).unwrap(), orig_a);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r29_non_unix_conflict_pair_bracketed_recheck_control() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "constant-r29-conflict-bracketed-{}-{nanos}",
            std::process::id(),
        ));
        fs::create_dir_all(&dir).unwrap();
        let swap = dir.join(".f.md.swap-r29");
        let keep = dir.join(".f.md.recovered-conflict-r29");
        let payload = b"CONFLICT_PAIR_BRACKETED_R29_P1C";
        fs::write(&swap, payload).unwrap();
        fs::hard_link(&swap, &keep).unwrap();
        let md = fs::symlink_metadata(&keep).unwrap();
        let expected_meta: NonUnixFileMeta = (md.len(), md.modified().ok());

        // Positive control: matching metadata on both swap and keep succeeds.
        verify_conflict_pair_metadata_bracketed(&swap, &keep, expected_meta)
            .expect("matching conflict pair must pass bracketed metadata recheck");

        // Negative control 1 (R29 Control #6): `keep_path` disappears after expensive hashing ->
        // MUST fail closed with `"R29 P1-C"` before removing `swap_path`!
        fs::remove_file(&keep).unwrap();
        let err_missing = verify_conflict_pair_metadata_bracketed(&swap, &keep, expected_meta)
            .expect_err("R29 P1-C: disappeared keep_path MUST fail closed!");
        assert!(
            format!("{err_missing:#}").contains("R29 P1-C"),
            "expected R29 P1-C diagnostic, got: {err_missing:#}"
        );

        // Negative control 2: `keep_path` replaced by different-length file -> MUST fail closed!
        fs::write(&keep, b"DRIFTED_SHORTER").unwrap();
        let err_drift = verify_conflict_pair_metadata_bracketed(&swap, &keep, expected_meta)
            .expect_err("R29 P1-C: drifted keep_path metadata MUST fail closed!");
        assert!(
            format!("{err_drift:#}").contains("R29 P1-C"),
            "expected R29 P1-C diagnostic, got: {err_drift:#}"
        );

        // Negative control 3 (R30 P1-01): Same-length, preserved-mtime content substitution MUST
        // be caught by `verify_conflict_pair_content_and_metadata_for_retire` even when metadata
        // alone matches identically!
        let payload_sha = sha256::hex_bytes(payload);
        let same_len_diff: Vec<u8> = payload
            .iter()
            .map(|b| if *b == b'C' { b'X' } else { *b })
            .collect();
        assert_eq!(same_len_diff.len(), payload.len());
        assert_ne!(same_len_diff.as_slice(), payload);
        fs::write(&keep, &same_len_diff).unwrap();
        let orig_mtime = expected_meta.1.unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&keep)
            .unwrap()
            .set_modified(orig_mtime)
            .unwrap();
        // Metadata-only check alone passes because length + mtime match:
        verify_conflict_pair_metadata_bracketed(&swap, &keep, expected_meta)
            .expect("metadata-only bracketed check cannot detect same-length preserved-mtime edit");
        // Full post-callback content + metadata check MUST fail closed with `"R30 P1-01"`!
        let err_sub = verify_conflict_pair_content_and_metadata_for_retire(
            &swap,
            &keep,
            &payload_sha,
            expected_meta,
        )
        .expect_err("R30 P1-01: same-length preserved-mtime substitution MUST fail closed!");
        assert!(
            format!("{err_sub:#}").contains("R30 P1-01"),
            "expected R30 P1-01 diagnostic, got: {err_sub:#}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn r30_archive_post_callback_alias_recheck_and_rm_quarantine_controls() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "constant-r30-archive-controls-{}-{nanos}",
            std::process::id(),
        ));
        fs::create_dir_all(&dir).unwrap();

        // 1. R30 Control #2 (P0-03) + R31 §5 strengthened proof:
        //    Replacing a staging alias OR restored hard-link alias DURING `before_unlink` MUST be
        //    caught strictly BEFORE `.iso` isolation! We pre-place a sentinel file at `{alias}.iso`
        //    AND arm `TEST_FSYNC_DIR_FAIL_ONCE` inside `before_unlink` so any attempt to isolate
        //    into `.iso` would fail with `EEXIST`/`EIO`; returning `Ok(false)` with sentinel intact
        //    and `TEST_FSYNC_DIR_FAIL_ONCE` unconsumed PROVES isolation was strictly prevented!
        //    For the restored alias, we ALSO link a 3rd temporary alias to `rdest` so `rdest` keeps
        //    `st_nlink == 2` across the callback — proving the post-callback pathname identity check
        //    (NOT the link-count guard!) caught the replacement!
        {
            // (a) Staging alias replaced during `before_unlink`:
            let dest = dir.join("r30-stg-recheck.md");
            let stg = dir.join(".r30-stg-recheck.md.swap-r30-stg");
            let stg_iso = iso_sibling_path_for(&stg).unwrap();
            let sentinel_iso = b"SENTINEL_ISO_PREEXISTING_R31";
            let stg_bytes = b"STAGING_ALIAS_BYTES_R30_P003";
            let indep_bytes = b"INDEPENDENT_REPL_DURING_CB_R30";
            fs::write(&stg, stg_bytes).unwrap();
            let stg_id = stat_dev_ino_no_follow(&stg).unwrap();
            let stg_cb = stg.clone();
            let stg_iso_cb = stg_iso.clone();
            let repl_tmp = dir.join("r30-stg-repl-tmp");
            let removed = unlink_staging_hardlink_if_owned_with_mode_and_disposition(
                &stg,
                Some(&dest),
                stg_id,
                &sha256::hex_bytes(stg_bytes),
                None,
                || {
                    fs::write(&repl_tmp, indep_bytes).unwrap();
                    fs::rename(&repl_tmp, &stg_cb).unwrap();
                    fs::write(&stg_iso_cb, sentinel_iso).unwrap();
                    TEST_FSYNC_DIR_FAIL_ONCE.set(true);
                    Ok(())
                },
            )
            .unwrap();
            assert!(
                TEST_FSYNC_DIR_FAIL_ONCE.replace(false),
                "R31 §5: dir fsync must NOT have run — proving isolation was strictly prevented!"
            );
            assert!(
                !removed,
                "R30 P0-03: replaced staging alias must NOT be unlinked!"
            );
            assert_eq!(
                fs::read(&stg).unwrap(),
                indep_bytes,
                "R30 P0-03: independent replacement MUST stay untouched at original pathname!"
            );
            assert_eq!(
                fs::read(&stg_iso).unwrap(),
                sentinel_iso,
                "R31 §5: pre-existing .iso sentinel MUST remain untouched (proving zero isolation attempt)!"
            );

            // (b) Restored hard-link alias replaced during `before_unlink` while `rdest` retains
            //     `st_nlink == 2` via an extra hard link so the post-callback pathname identity
            //     check (NOT the link-count check!) is what prevents isolation:
            let rdest = dir.join("r30-rest-recheck.md");
            let ralias = dir.join(".r30-rest-recheck.md.swap-r30-rest");
            let ralias_iso = iso_sibling_path_for(&ralias).unwrap();
            let rdest_keep_nlink2 = dir.join("r30-rest-extra-link.md");
            let rest_bytes = b"RESTORED_ALIAS_BYTES_R30_P003";
            fs::write(&rdest, rest_bytes).unwrap();
            fs::hard_link(&rdest, &ralias).unwrap();
            let rest_id = stat_dev_ino_no_follow(&ralias).unwrap();
            let ralias_cb = ralias.clone();
            let ralias_iso_cb = ralias_iso.clone();
            let rdest_cb = rdest.clone();
            let rdest_extra_cb = rdest_keep_nlink2.clone();
            let r_tmp = dir.join("r30-rest-repl-tmp");
            let removed2 = unlink_restored_hardlink_alias_if_same_as_dest_with_disposition(
                &ralias,
                &rdest,
                rest_id,
                &sha256::hex_bytes(rest_bytes),
                None,
                || {
                    fs::write(&r_tmp, indep_bytes).unwrap();
                    fs::rename(&r_tmp, &ralias_cb).unwrap();
                    // Keep `rdest` at `st_nlink == 2` so `nlink_before` matches!
                    fs::hard_link(&rdest_cb, &rdest_extra_cb).unwrap();
                    fs::write(&ralias_iso_cb, sentinel_iso).unwrap();
                    TEST_FSYNC_DIR_FAIL_ONCE.set(true);
                    Ok(())
                },
            )
            .unwrap();
            assert!(
                TEST_FSYNC_DIR_FAIL_ONCE.replace(false),
                "R31 §5: dir fsync must NOT have run on replaced restored alias!"
            );
            assert!(
                !removed2,
                "R30 P0-03: replaced restored alias must NOT be unlinked!"
            );
            assert_eq!(
                fs::read(&ralias).unwrap(),
                indep_bytes,
                "R30 P0-03: independent replacement at restored alias MUST stay untouched!"
            );
            assert_eq!(
                fs::read(&ralias_iso).unwrap(),
                sentinel_iso,
                "R31 §5: pre-existing restored-alias .iso sentinel MUST remain untouched!"
            );
        }

        // 2. R30 Control #5 (P0-02 & P1-02): General `.rm-*` quarantine primitive
        //    (`unlink_in_dir_fd_if_dev_ino_and_sha_with_wal_hooks`):
        //    (a) Non-replacing detach MUST refuse to overwrite an independent occupant appearing
        //        at `q_path` during `before_quarantine_wal`;
        //    (b) Post-detach verification `Err` MUST restore `q_path -> path` cleanly;
        //    (c) Simultaneous restoration failure + directory-sync failure MUST preserve BOTH
        //        error diagnostics!
        {
            // (a) Non-replacing `.rm-*` detach:
            let target = dir.join("r30-rm-noreplace.md");
            let t_bytes = b"TARGET_FOR_RM_NOREPLACE_R30";
            let occ_bytes = b"OCCUPANT_AT_RM_QPATH_R30";
            fs::write(&target, t_bytes).unwrap();
            let t_id = stat_dev_ino_no_follow(&target).unwrap();
            let mut seen_q: Option<PathBuf> = None;
            let err_occ = unlink_in_dir_fd_if_dev_ino_and_sha_with_wal(
                &target,
                t_id,
                Some(&sha256::hex_bytes(t_bytes)),
                |q_p| {
                    seen_q = Some(q_p.to_path_buf());
                    fs::write(q_p, occ_bytes).unwrap();
                    Ok(())
                },
            )
            .expect_err("R30 P0-02: general .rm-* quarantine MUST NOT overwrite occupant!");
            assert!(
                format!("{err_occ:#}").contains("R30 P0-02"),
                "expected R30 P0-02 diagnostic, got: {err_occ:#}"
            );
            assert_eq!(fs::read(&target).unwrap(), t_bytes);
            assert_eq!(fs::read(seen_q.as_ref().unwrap()).unwrap(), occ_bytes);

            // (b) Post-detach verification Err restores `q_path -> target` cleanly:
            let target2 = dir.join("r30-rm-verr-restore.md");
            fs::write(&target2, t_bytes).unwrap();
            let t2_id = stat_dev_ino_no_follow(&target2).unwrap();
            let mut seen_q2: Option<PathBuf> = None;
            let err_ver = unlink_in_dir_fd_if_dev_ino_and_sha_inner(
                &target2,
                t2_id,
                Some(&sha256::hex_bytes(t_bytes)),
                MAX_DRY_MASTER_BYTES,
                |q_p| {
                    seen_q2 = Some(q_p.to_path_buf());
                    Ok(())
                },
                VerifyUnlinkHooks {
                    inject_post_iso_io_err_for_test: true,
                    ..Default::default()
                },
            )
            .expect_err("R30 P1-02: post-detach verification Err must fail loudly!");
            assert!(
                format!("{err_ver:#}").contains("R30 P1-02"),
                "expected R30 P1-02 diagnostic, got: {err_ver:#}"
            );
            assert_eq!(
                fs::read(&target2).unwrap(),
                t_bytes,
                "R30 P1-02: detached target MUST be restored back from .rm-* on verification Err!"
            );
            assert!(!seen_q2.as_ref().unwrap().exists());

            // (c) Simultaneous restore failure + dir-fsync failure preserves BOTH diagnostics:
            let target3 = dir.join("r30-rm-verr-compound.md");
            fs::write(&target3, t_bytes).unwrap();
            let t3_id = stat_dev_ino_no_follow(&target3).unwrap();
            let target3_cb = target3.clone();
            let gate_fail = move || -> Result<bool> {
                // Occupy `target3` right after `.rm-*` detach (before `.iso` isolation), arm
                // `TEST_FSYNC_DIR_FAIL_ONCE`, and return an error so `restore_q_and_bail` hits
                // BOTH `EEXIST` on `q_c -> leaf_c` AND `EIO` on `fsync_dir_fd_strict`!
                fs::write(&target3_cb, b"REOCCUPIED_TARGET3_R30").unwrap();
                TEST_FSYNC_DIR_FAIL_ONCE.set(true);
                bail!("injected post-detach verification gate error")
            };
            let err_comp = unlink_in_dir_fd_if_dev_ino_and_sha_inner(
                &target3,
                t3_id,
                Some(&sha256::hex_bytes(t_bytes)),
                MAX_DRY_MASTER_BYTES,
                |_| Ok(()),
                VerifyUnlinkHooks {
                    pre_commit_gate: Some(&gate_fail),
                    ..Default::default()
                },
            )
            .expect_err("R30 P1-02: compound restore + dir-fsync failure must fail loudly!");
            TEST_FSYNC_DIR_FAIL_ONCE.set(false);
            let comp_msg = format!("{err_comp:#}");
            assert!(
                comp_msg.contains("R30 P1-02")
                    && comp_msg.contains("restore to")
                    && comp_msg.contains("failed syncing parent dir"),
                "R30 P1-02: BOTH restore error AND dir-sync error must be preserved, got: {comp_msg}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn r31_archive_iso_reoccupation_post_unlink_sync_and_compound_controls() {
        use std::ffi::CString;
        use std::os::unix::io::AsRawFd;

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "constant-r31-archive-controls-{}-{nanos}",
            std::process::id(),
        ));
        fs::create_dir_all(&dir).unwrap();

        // 1. R31 P0-C (occupied `.rm-*` during `.iso` recovery):
        //    After `target -> .rm-* -> .rm-*.iso`, an independent file `X` appears at the vacated
        //    `.rm-*` pathname inside `post_iso_hash_hook` and a post-isolation error fires!
        //    Inner verifier fails `.iso -> .rm-*` with `EEXIST` and returns `AtIso(.rm-*.iso)`.
        //    Outer `restore_q_and_bail` MUST verify `detached_id`, restore genuine original `T`
        //    from `.rm-*.iso -> target`, and leave unrelated `X` completely untouched at `.rm-*`!
        {
            let target = dir.join("r31-p0c-target.md");
            let orig_bytes = b"ORIGINAL_DETACHED_T_R31_P0C";
            let indep_x = b"INDEPENDENT_REOCCUPY_X_AT_RM_R31_P0C";
            fs::write(&target, orig_bytes).unwrap();
            let t_id = stat_dev_ino_no_follow(&target).unwrap();
            let q_cell: std::cell::RefCell<Option<PathBuf>> = std::cell::RefCell::new(None);
            let mut phases_seen: Vec<QuarantineDetachPhase> = Vec::new();
            let occupy_q_after_iso = || {
                let qp = q_cell.borrow().clone().unwrap();
                assert!(
                    !qp.exists(),
                    "q_path must be vacated into .iso when post_iso_hash_hook runs"
                );
                assert!(
                    iso_sibling_path_for(&qp).unwrap().exists(),
                    ".rm-*.iso must hold original detached file during post_iso_hash_hook"
                );
                fs::write(&qp, indep_x).unwrap();
            };
            let post_iso_gate_calls = std::cell::Cell::new(0usize);
            let post_iso_err = || -> Result<bool> {
                // Use a pure call counter (never reading `q_path` on Linux while `F_WRLCK` is held!)
                // to fail strictly on the second (post-isolation) gate call after `occupy_q_after_iso`.
                let n = post_iso_gate_calls.get() + 1;
                post_iso_gate_calls.set(n);
                if n >= 2 {
                    bail!("injected post-isolation error after .rm-* reoccupation");
                }
                Ok(true)
            };
            let err = unlink_in_dir_fd_if_dev_ino_and_sha_inner_phases(
                &target,
                t_id,
                Some(&sha256::hex_bytes(orig_bytes)),
                MAX_DRY_MASTER_BYTES,
                |q_p, phase| {
                    phases_seen.push(phase);
                    if phase == QuarantineDetachPhase::BeforeDetach {
                        *q_cell.borrow_mut() = Some(q_p.to_path_buf());
                    }
                    Ok(())
                },
                VerifyUnlinkHooks {
                    post_iso_hash_hook: Some(&occupy_q_after_iso),
                    pre_commit_gate: Some(&post_iso_err),
                    ..Default::default()
                },
            )
            .expect_err("R31 P0-C: post-isolation error must fail loudly!");
            assert_eq!(
                phases_seen,
                vec![
                    QuarantineDetachPhase::BeforeDetach,
                    QuarantineDetachPhase::DetachSucceeded {
                        detached_dev_ino: t_id,
                    },
                    QuarantineDetachPhase::Disposed,
                ]
            );
            assert!(
                format!("{err:#}").contains("directly from isolated sibling"),
                "expected direct .iso restoration diagnostic, got: {err:#}"
            );
            assert_eq!(
                fs::read(&target).unwrap(),
                orig_bytes,
                "R31 P0-C: target MUST receive genuine original T (NEVER unrelated X!)"
            );
            assert_eq!(
                stat_dev_ino_no_follow(&target),
                Some(t_id),
                "R31 P0-C: restored target MUST preserve original detached inode!"
            );
            let qp = q_cell.borrow().clone().unwrap();
            assert_eq!(
                fs::read(&qp).unwrap(),
                indep_x,
                "R31 P0-C: unrelated X at .rm-* MUST stay completely untouched!"
            );
            assert!(
                !iso_sibling_path_for(&qp).unwrap().exists(),
                "R31 P0-C: .rm-*.iso must have been restored directly to target!"
            );
        }

        // 2. R31 P0-C + P1-A (post-unlink I/O error + simultaneous dir-fsync error + occupied `.rm-*`):
        //    Once `unlinkat(iso_c)` has succeeded, inner verifier returns `AlreadyDisposed` AND
        //    captures post-unlink `fsync_dir_fd_strict` error (never discarding it with `let _ =`).
        //    Outer `restore_q_and_bail` MUST NOT move an unrelated file occupying `.rm-*` into `target`!
        {
            let target = dir.join("r31-post-unlink-eio.md");
            let orig_bytes = b"TARGET_ALREADY_UNLINKED_R31";
            let unrelated_z = b"UNRELATED_Z_AT_RM_AFTER_UNLINK_R31";
            fs::write(&target, orig_bytes).unwrap();
            let t_id = stat_dev_ino_no_follow(&target).unwrap();
            let q_cell: std::cell::RefCell<Option<PathBuf>> = std::cell::RefCell::new(None);
            let after_unlink_cb = || {
                let qp = q_cell.borrow().clone().unwrap();
                fs::write(&qp, unrelated_z).unwrap();
                TEST_FSYNC_DIR_FAIL_ONCE.set(true);
            };
            let err = unlink_in_dir_fd_if_dev_ino_and_sha_inner_phases(
                &target,
                t_id,
                Some(&sha256::hex_bytes(orig_bytes)),
                MAX_DRY_MASTER_BYTES,
                |q_p, phase| {
                    if phase == QuarantineDetachPhase::BeforeDetach {
                        *q_cell.borrow_mut() = Some(q_p.to_path_buf());
                    }
                    Ok(())
                },
                VerifyUnlinkHooks {
                    inject_post_unlink_io_err_for_test: true,
                    after_unlink_before_lease_hook: Some(&after_unlink_cb),
                    ..Default::default()
                },
            )
            .expect_err("R31 P1-A: post-unlink I/O error must fail loudly!");
            TEST_FSYNC_DIR_FAIL_ONCE.set(false);
            let msg = format!("{err:#}");
            assert!(
                msg.contains("post-unlink I/O error") && msg.contains("directory fsync failed"),
                "R31 P1-A: BOTH post-unlink I/O error AND directory fsync error must be reported, got: {msg}"
            );
            assert!(
                !msg.contains("quarantined object preserved at"),
                "R31 P0-C: already-unlinked path must NOT emit false preservation diagnostic, got: {msg}"
            );
            assert!(
                !target.exists(),
                "R31 P0-C: unrelated Z at .rm-* MUST NOT be promoted into unlinked target!"
            );
            assert_eq!(
                fs::read(q_cell.borrow().as_ref().unwrap()).unwrap(),
                unrelated_z,
                "R31 P0-C: unrelated Z at .rm-* MUST stay untouched!"
            );
        }

        // 3. R31 P1-A (compound restore_err + sync_err in `pre_commit_gate Ok(false)` AND
        //    `iso_busy_reason` branches of `verify_and_unlink_regular_held_fd_inner`):
        //    A simultaneous `fsync_dir_fd_strict` failure MUST NEVER mask `restore_err`!
        {
            let dir_fd = open_dir_fd_contained(&dir, None, false).unwrap();

            // (a) `pre_commit_gate` returning `Ok(false)` after `.iso` isolation:
            let gname = ".r31-gate-abort.rm-0001";
            let gpath = dir.join(gname);
            let gbytes = b"GATE_ABORT_COMPOUND_R31_P1A";
            fs::write(&gpath, gbytes).unwrap();
            let gid = stat_dev_ino_no_follow(&gpath).unwrap();
            let gpath_cb = gpath.clone();
            let occupy_and_fail_sync = || {
                fs::write(&gpath_cb, b"OCCUPANT_BLOCKS_ISO_RESTORE").unwrap();
                TEST_FSYNC_DIR_FAIL_ONCE.set(true);
            };
            let call_count = std::cell::Cell::new(0usize);
            let gate_abort_second_call = || -> Result<bool> {
                let n = call_count.get() + 1;
                call_count.set(n);
                Ok(n == 1)
            };
            let g_c = CString::new(gname).unwrap();
            let err_gate = verify_and_unlink_regular_held_fd_inner(
                dir_fd.as_raw_fd(),
                &g_c,
                None,
                short_sibling_prefix(gname),
                Some(gid),
                None,
                &sha256::hex_bytes(gbytes),
                MAX_DRY_MASTER_BYTES,
                1,
                VerifyUnlinkHooks {
                    post_iso_hash_hook: Some(&occupy_and_fail_sync),
                    pre_commit_gate: Some(&gate_abort_second_call),
                    ..Default::default()
                },
            )
            .expect_err("R31 P1-A: gate-abort restore + sync failure must fail loudly!");
            TEST_FSYNC_DIR_FAIL_ONCE.set(false);
            let gmsg = format!("{err_gate:#}");
            assert!(
                gmsg.contains("because restore failed") && gmsg.contains("directory fsync failed"),
                "R31 P1-A: gate-abort branch MUST preserve BOTH restore_err and sync_err, got: {gmsg}"
            );

            // (b) `iso_busy_reason` (`TEST_LATE_CONTENTION_AFTER_ISO_ONCE`) on a NON-isolated
            //     `.rm-*` sibling with simultaneous re-occupation (`EEXIST` on `.iso -> .rm-*`) AND
            //     `EIO` on `fsync_dir_fd_strict` MUST preserve contention reason + restore_err +
            //     `directory fsync failed` (`R31` P1-A / `R32` §6)!
            let bname = ".r31-busy-abort.rm-0002";
            let bpath = dir.join(bname);
            let bbytes = b"BUSY_ABORT_COMPOUND_R31_P1A";
            let b_occ = b"OCCUPANT_BLOCKS_BUSY_ISO_RESTORE";
            fs::write(&bpath, bbytes).unwrap();
            let bid = stat_dev_ino_no_follow(&bpath).unwrap();
            let bpath_cb = bpath.clone();
            let occupy_after_iso_and_arm = || {
                fs::write(&bpath_cb, b_occ).unwrap();
                TEST_LATE_CONTENTION_AFTER_ISO_ONCE.set(true);
                TEST_FSYNC_DIR_FAIL_ONCE.set(true);
            };
            let b_c = CString::new(bname).unwrap();
            let err_busy = verify_and_unlink_regular_held_fd_inner(
                dir_fd.as_raw_fd(),
                &b_c,
                None,
                short_sibling_prefix(bname),
                Some(bid),
                None,
                &sha256::hex_bytes(bbytes),
                MAX_DRY_MASTER_BYTES,
                1,
                VerifyUnlinkHooks {
                    after_iso_rename_hook: Some(&occupy_after_iso_and_arm),
                    ..Default::default()
                },
            )
            .expect_err("R31 P1-A: iso_busy_reason + restore + sync failure must fail loudly!");
            TEST_LATE_CONTENTION_AFTER_ISO_ONCE.set(false);
            TEST_FSYNC_DIR_FAIL_ONCE.set(false);
            let bmsg = format!("{err_busy:#}");
            assert!(
                bmsg.contains("retryable contention after isolating")
                    && bmsg.contains("because restore failed")
                    && bmsg.contains("directory fsync failed"),
                "R31 P1-A: iso_busy_reason branch MUST preserve contention reason + restore_err + sync_err, got: {bmsg}"
            );
            assert_eq!(fs::read(&bpath).unwrap(), b_occ);
            assert_eq!(
                fs::read(iso_sibling_path_for(&bpath).unwrap()).unwrap(),
                bbytes
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn r32_archive_p0_02_03_04_p1_01_03_controls() {
        use std::ffi::CString;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::os::unix::io::AsRawFd;

        let dir = std::env::temp_dir().join(format!("constant-r32-arch-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        // 1. R32 P0-02: Partial `linkat`+`unlinkat` fallback failure leaves a 2-link hard-link
        //    pair `(target, q_path)`. It MUST NOT emit `DetachFailed` (must leave WAL ambiguous!),
        //    and `reconcile_quarantine_unlink_with_conflict_tags_and_detach_state` with
        //    `detach_state = None` MUST cleanly drop the 2-link alias!
        {
            let target = dir.join("r32-p002-partial-link.md");
            let orig = b"PARTIAL_LINK_FALLBACK_ORIG_R32";
            fs::write(&target, orig).unwrap();
            let t_id = stat_dev_ino_no_follow(&target).unwrap();
            let q_cell: std::cell::RefCell<Option<PathBuf>> = std::cell::RefCell::new(None);
            let mut phases: Vec<QuarantineDetachPhase> = Vec::new();
            let err = unlink_in_dir_fd_if_dev_ino_and_sha_with_wal_phases(
                &target,
                t_id,
                Some(&sha256::hex_bytes(orig)),
                |q_p, phase| {
                    phases.push(phase);
                    if phase == QuarantineDetachPhase::BeforeDetach {
                        *q_cell.borrow_mut() = Some(q_p.to_path_buf());
                        // Arm strictly AFTER `probe_noreplace_capability_in_dir_fd` and BEFORE
                        // the real `leaf_c -> q_c` detach rename!
                        TEST_FORCE_NOREPLACE_LINK_FALLBACK_PARTIAL_ONCE.set(true);
                    }
                    Ok(())
                },
            )
            .expect_err("R32 P0-02: partial linkat fallback failure must fail loudly!");
            TEST_FORCE_NOREPLACE_LINK_FALLBACK_PARTIAL_ONCE.set(false);
            let msg = format!("{err:#}");
            assert!(
                msg.contains("R32 P0-02"),
                "expected R32 P0-02 diagnostic on partial linkat failure, got: {msg}"
            );
            assert_eq!(
                phases,
                vec![QuarantineDetachPhase::BeforeDetach],
                "R32 P0-02: partial post-linkat failure MUST NEVER emit DetachFailed!"
            );
            let qp = q_cell.borrow().clone().unwrap();
            assert_eq!(stat_dev_ino_no_follow(&qp), Some(t_id));
            assert_eq!(fs::symlink_metadata(&target).unwrap().nlink(), 2);

            // Ambiguous WAL (`detach_state: None`) reconciles the 2-link hard-link alias cleanly!
            reconcile_quarantine_unlink_with_conflict_tags_and_detach_state(
                &target,
                &qp,
                t_id,
                Some(&sha256::hex_bytes(orig)),
                &["r32-p002"],
                None,
                None,
            )
            .expect("R32 P0-02: ambiguous reconciliation must drop surviving 2-link alias");
            assert!(
                !qp.exists(),
                "R32 P0-02: 2-link alias q_path must be removed"
            );
            assert_eq!(fs::symlink_metadata(&target).unwrap().nlink(), 1);
            assert_eq!(fs::read(&target).unwrap(), orig);
        }

        // 2. R32 P0-03: Concurrent replacement of `.iso` AFTER initial `fstatat(iso_c) == actual_id`
        //    and BEFORE hash verification (while mutating the held inode so `!iso_content_ok`
        //    triggers and dropping `actual_id` to `nlink == 0`) MUST rescue the mutated original
        //    from the held FD and MUST NEVER promote unrelated `X` from `.iso` into `target`!
        {
            let dir_fd = open_dir_fd_contained(&dir, None, false).unwrap();
            let target = dir.join("r32-p003-live-target.md");
            let qname = ".r32-p003-live-target.md.rm-0001";
            let qpath = dir.join(qname);
            let iso_path = iso_sibling_path_for(&qpath).unwrap();
            let orig = b"ORIG_BEFORE_P003_EDIT";
            let mutated = b"MUTATED_HELD_INODE_P003_CONTENT";
            let indep_x = b"UNRELATED_X_REPLACING_ISO_P003";
            fs::write(&qpath, orig).unwrap();
            let orig_id = stat_dev_ino_no_follow(&qpath).unwrap();
            // R32 §5 Linux lease safety: pre-open a writable FD BEFORE entering the verifier and
            // pass `skip_open_fd_check_for_test: true` so mutating the held inode NEVER opens the
            // isolated pathname under an active Linux `F_WRLCK` kernel file lease!
            let w_fh =
                std::cell::RefCell::new(fs::OpenOptions::new().write(true).open(&qpath).unwrap());
            let iso_for_cb = iso_path.clone();
            let dir_for_cb = dir.clone();
            let replace_iso_cb = || {
                use std::io::{Seek as _, SeekFrom, Write as _};
                let mut f = w_fh.borrow_mut();
                f.set_len(0).unwrap();
                f.seek(SeekFrom::Start(0)).unwrap();
                f.write_all(mutated).unwrap();
                f.sync_all().unwrap();
                let tmp_x = dir_for_cb.join(".r32-p003-x.tmp");
                fs::write(&tmp_x, indep_x).unwrap();
                fs::rename(&tmp_x, &iso_for_cb).unwrap();
            };
            let q_c = CString::new(qname).unwrap();
            let t_c = CString::new("r32-p003-live-target.md").unwrap();
            let (outcome, loc) = verify_and_unlink_regular_held_fd_detailed(
                dir_fd.as_raw_fd(),
                &q_c,
                Some(&t_c),
                short_sibling_prefix("r32-p003-live-target.md"),
                Some(orig_id),
                None,
                &sha256::hex_bytes(orig),
                MAX_DRY_MASTER_BYTES,
                1,
                VerifyUnlinkHooks {
                    skip_open_fd_check_for_test: true,
                    after_iso_verify_before_hash_hook: Some(&replace_iso_cb),
                    ..Default::default()
                },
            )
            .expect("R32 P0-03: live-FD rescue when .iso replaced by X must succeed safely");
            assert_eq!(
                outcome,
                VerifyUnlinkOutcome::RescuedConcurrentEdit {
                    rescued_name: "r32-p003-live-target.md".to_string(),
                    lease_broken: false,
                }
            );
            assert_eq!(loc, VerifyUnlinkLocation::AlreadyDisposed);
            assert_eq!(
                fs::read(&target).unwrap(),
                mutated,
                "R32 P0-03: target MUST receive mutated original bytes, NEVER unrelated X!"
            );
            assert_eq!(
                fs::read(&iso_path).unwrap(),
                indep_x,
                "R32 P0-03: unrelated X at .iso MUST remain completely untouched!"
            );
        }

        // 3. R32 P0-04: Both unsupported-FS fallback AND native exchange replacement paths MUST
        //    pin their moved-out inode and REFUSE to promote/reverse-exchange an unrelated `X`!
        {
            // (a) Unsupported-FS fallback: replace `.quarantine-*` with unrelated `X` before check!
            let dest_fb = dir.join("r32-p004-fallback.md");
            let orig_fb = b"ORIG_FB_DEST_R32";
            let staged_fb = b"NEW_STAGED_FB_R32";
            let indep_x = b"UNRELATED_X_AT_FALLBACK_Q_R32";
            fs::write(&dest_fb, orig_fb).unwrap();
            let (orig_fb_sha, orig_fb_stat) =
                stat_and_hash_regular_file_no_follow(&dest_fb, MAX_DRY_MASTER_BYTES).unwrap();
            let q_seen: std::rc::Rc<std::cell::RefCell<Option<PathBuf>>> =
                std::rc::Rc::new(std::cell::RefCell::new(None));
            let q_seen_cb = q_seen.clone();
            let dir_cb = dir.clone();
            TEST_FORCE_EXCHANGE_UNSUPPORTED_COUNT.set(1);
            TEST_AFTER_FALLBACK_QUARANTINE_HOOK.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move |qp: &Path| {
                    *q_seen_cb.borrow_mut() = Some(qp.to_path_buf());
                    let tmp_x = dir_cb.join(".r32-p004-fb-x.tmp");
                    fs::write(&tmp_x, indep_x).unwrap();
                    fs::rename(&tmp_x, qp).unwrap();
                }));
            });
            let res_fb = replace_atomic_checked_preimage_mode_with_swap_and_displaced_wal(
                &dest_fb,
                staged_fb,
                0o600,
                orig_fb_stat,
                Some(orig_fb_sha.as_str()),
                |_, _| Ok(()),
                |_, _| Ok(()),
            );
            TEST_FORCE_EXCHANGE_UNSUPPORTED_COUNT.set(0);
            TEST_AFTER_FALLBACK_QUARANTINE_HOOK.with(|cell| {
                *cell.borrow_mut() = None;
            });
            let err_fb = res_fb.expect_err("R32 P0-04 fallback must fail loudly when q replaced!");
            assert!(
                format!("{err_fb:#}").contains("R32 P0-04"),
                "expected R32 P0-04 fallback error, got: {err_fb:#}"
            );
            assert!(
                !dest_fb.exists(),
                "R32 P0-04: unrelated X MUST NOT be promoted into vacant dest_fb!"
            );
            let qp = q_seen.borrow().clone().unwrap();
            assert_eq!(
                fs::read(&qp).unwrap(),
                indep_x,
                "R32 P0-04: unrelated X at fallback quarantine path MUST stay untouched!"
            );

            // (b) Native exchange: replace `.swap-*` with unrelated `X` right after exchange!
            let dest_ex = dir.join("r32-p004-exchange.md");
            let orig_ex = b"ORIG_EX_DEST_R32";
            let staged_ex = b"NEW_STAGED_EX_R32";
            let indep_x2 = b"UNRELATED_X_AT_EXCHANGE_SWAP_R32";
            fs::write(&dest_ex, orig_ex).unwrap();
            let (orig_ex_sha, orig_ex_stat) =
                stat_and_hash_regular_file_no_follow(&dest_ex, MAX_DRY_MASTER_BYTES).unwrap();
            let swap_seen: std::rc::Rc<std::cell::RefCell<Option<PathBuf>>> =
                std::rc::Rc::new(std::cell::RefCell::new(None));
            let swap_seen_cb = swap_seen.clone();
            let dir_cb2 = dir.clone();
            TEST_AFTER_EXCHANGE_BEFORE_VERIFY_HOOK.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move |sp: &Path| {
                    *swap_seen_cb.borrow_mut() = Some(sp.to_path_buf());
                    let tmp_x = dir_cb2.join(".r32-p004-ex-x.tmp");
                    fs::write(&tmp_x, indep_x2).unwrap();
                    fs::rename(&tmp_x, sp).unwrap();
                }));
            });
            let res_ex = replace_atomic_checked_preimage_mode_with_swap_and_displaced_wal(
                &dest_ex,
                staged_ex,
                0o600,
                orig_ex_stat,
                Some(orig_ex_sha.as_str()),
                |_, _| Ok(()),
                |_, _| Ok(()),
            );
            TEST_AFTER_EXCHANGE_BEFORE_VERIFY_HOOK.with(|cell| {
                *cell.borrow_mut() = None;
            });
            // On platforms supporting native exchange (macOS/Linux), hook fires and refuses reverse exchange!
            if let Some(sp) = swap_seen.borrow().clone() {
                let err_ex = res_ex
                    .expect_err("R32 P0-04 native exchange must refuse reverse-exchanging X!");
                assert!(
                    format!("{err_ex:#}").contains("R32 P0-04"),
                    "expected R32 P0-04 exchange error, got: {err_ex:#}"
                );
                assert_eq!(
                    fs::read(&dest_ex).unwrap(),
                    staged_ex,
                    "R32 P0-04: unrelated X MUST NOT be reverse-exchanged into dest_ex!"
                );
                assert_eq!(
                    fs::read(&sp).unwrap(),
                    indep_x2,
                    "R32 P0-04: unrelated X at .swap-* MUST stay untouched!"
                );
            }
        }

        // 4. R32 P1-01 + P0-01: Simultaneous distinct `.rm-*` (unrelated `X`) AND `.rm-*.iso`
        //    (original `B` OR modified pinned `detached_dev_ino` `D`) MUST reconcile `.rm-*.iso`
        //    directly without wedging on `EEXIST`, AND unrelated `X` MUST NEVER be promoted!
        {
            // (a) `.rm-*.iso` holds frozen `0o400` verified original `B`, `.rm-*` holds unrelated `X`:
            let t_a = dir.join("r32-dual-a.md");
            let q_a = dir.join(".r32-dual-a.md.rm-0001");
            let iso_a = iso_sibling_path_for(&q_a).unwrap();
            let b_bytes = b"VERIFIED_ORIG_B_IN_ISO_R32";
            let x_bytes = b"UNRELATED_X_AT_RM_DUAL_A_R32";
            fs::write(&iso_a, b_bytes).unwrap();
            let b_id = stat_dev_ino_no_follow(&iso_a).unwrap();
            fs::set_permissions(&iso_a, fs::Permissions::from_mode(0o400)).unwrap();
            fs::write(&q_a, x_bytes).unwrap();
            reconcile_quarantine_unlink_with_conflict_tags_and_detach_state(
                &t_a,
                &q_a,
                b_id,
                Some(&sha256::hex_bytes(b_bytes)),
                &["r32-dual"],
                Some(QuarantineDetachState::Detached),
                Some(b_id),
            )
            .expect(
                "R32 P1-01: dual .rm-* + .rm-*.iso (verified B) must reconcile without EEXIST!",
            );
            assert!(!iso_a.exists(), "verified B at .rm-*.iso must be unlinked");
            assert!(
                !t_a.exists(),
                "unrelated X must NOT be promoted into target"
            );
            assert_eq!(fs::read(&q_a).unwrap(), x_bytes);

            // (b) `.rm-*.iso` holds pinned displaced writer `D` (`detached_dev_ino == d_id`),
            //     `.rm-*` holds unrelated `X`, `target` is vacant -> `D` restored directly to `target`,
            //     `X` stays untouched at `.rm-*`!
            let t_b = dir.join("r32-dual-b.md");
            let q_b = dir.join(".r32-dual-b.md.rm-0002");
            let iso_b = iso_sibling_path_for(&q_b).unwrap();
            let d_bytes = b"PINNED_DETACHED_WRITER_D_IN_ISO_R32";
            let x_bytes2 = b"UNRELATED_X_AT_RM_DUAL_B_R32";
            fs::write(&iso_b, d_bytes).unwrap();
            let d_id = stat_dev_ino_no_follow(&iso_b).unwrap();
            fs::write(&q_b, x_bytes2).unwrap();
            reconcile_quarantine_unlink_with_conflict_tags_and_detach_state(
                &t_b,
                &q_b,
                (777_001, 777_002),
                Some(&sha256::hex_bytes(b"EXPECTED_OLD_B")),
                &["r32-dual"],
                Some(QuarantineDetachState::Detached),
                Some(d_id),
            )
            .expect("R32 P1-01: dual .rm-* + .rm-*.iso (pinned D) must restore D without EEXIST!");
            assert!(!iso_b.exists());
            assert_eq!(fs::read(&t_b).unwrap(), d_bytes);
            assert_eq!(stat_dev_ino_no_follow(&t_b), Some(d_id));
            assert_eq!(fs::read(&q_b).unwrap(), x_bytes2);

            // (c) R32 P0-01 negative control: `Detached { detached_dev_ino: stale_b_id }` with
            //     UNRELATED `X` occupying `.rm-*` and vacant `target` -> `X` MUST NOT be promoted!
            let t_c = dir.join("r32-p001-reocc.md");
            let q_c = dir.join(".r32-p001-reocc.md.rm-0003");
            let x_bytes3 = b"UNRELATED_X_REOCCUPYING_RM_R32_P001";
            fs::write(&q_c, x_bytes3).unwrap();
            reconcile_quarantine_unlink_with_conflict_tags_and_detach_state(
                &t_c,
                &q_c,
                (777_003, 777_004),
                Some(&sha256::hex_bytes(b"EXPECTED_OLD_B")),
                &["r32-p001"],
                Some(QuarantineDetachState::Detached),
                Some((777_003, 777_004)),
            )
            .expect("R32 P0-01: reoccupied .rm-* with non-matching inode must be skipped cleanly");
            assert!(
                !t_c.exists(),
                "R32 P0-01: unrelated X at .rm-* MUST NEVER be promoted into vacant target!"
            );
            assert_eq!(fs::read(&q_c).unwrap(), x_bytes3);
        }

        // 5. R32 P1-03: Simultaneous post-unlink `fsync_dir_fd_strict` error AND post-unlink
        //    lease break (`F_UNLCK`) MUST report BOTH (sync error MUST NEVER mask lease break!).
        {
            let dir_fd = open_dir_fd_contained(&dir, None, false).unwrap();
            let lname = ".r32-lease-sync.rm-0001";
            let lpath = dir.join(lname);
            let lbytes = b"LEASE_AND_SYNC_COMPOUND_R32_P103";
            fs::write(&lpath, lbytes).unwrap();
            let lid = stat_dev_ino_no_follow(&lpath).unwrap();
            let arm_sync_fail = || {
                TEST_FSYNC_DIR_FAIL_ONCE.set(true);
            };
            let l_c = CString::new(lname).unwrap();
            let (err_l, loc_l) = verify_and_unlink_regular_held_fd_detailed(
                dir_fd.as_raw_fd(),
                &l_c,
                None,
                short_sibling_prefix(lname),
                Some(lid),
                None,
                &sha256::hex_bytes(lbytes),
                MAX_DRY_MASTER_BYTES,
                1,
                VerifyUnlinkHooks {
                    inject_post_unlink_lease_result_for_test: Some(libc::F_UNLCK as libc::c_int),
                    after_unlink_before_lease_hook: Some(&arm_sync_fail),
                    ..Default::default()
                },
            )
            .expect_err("R32 P1-03: post-unlink lease break + sync error must fail loudly!");
            TEST_FSYNC_DIR_FAIL_ONCE.set(false);
            assert_eq!(loc_l, VerifyUnlinkLocation::AlreadyDisposed);
            let lmsg = format!("{err_l:#}");
            assert!(
                lmsg.contains("exclusive kernel write lease")
                    && lmsg.contains("directory fsync failed"),
                "R32 P1-03: post-unlink sync failure MUST NOT mask lease break! got: {lmsg}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn r33_archive_rescue_reverse_exchange_dual_occupancy_and_sync_controls() {
        use std::ffi::CString;
        use std::io::{Seek as _, SeekFrom, Write as _};
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::os::unix::io::AsRawFd;

        let dir = std::env::temp_dir().join(format!("constant-r33-arch-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        // 1. R32 P0-01 / P0-02: Native `replace_atomic_checked_preimage_mode_with_full_wal`
        //    persists `on_displaced_observed` immediately after exchange (BEFORE hook runs), AND
        //    persists `before_verified_displaced_unlink` before refusing reverse exchange when `X`
        //    replaces `.swap-*`!
        {
            let dest = dir.join("r33-p001-ex.md");
            let orig_a = b"ORIG_A_EXCHANGE_R33";
            let staged_b = b"STAGED_B_EXCHANGE_R33";
            let indep_x = b"INDEP_X_SWAP_REPL_R33";
            fs::write(&dest, orig_a).unwrap();
            let a_id = stat_dev_ino_no_follow(&dest).unwrap();
            let (a_sha, a_stat) =
                stat_and_hash_regular_file_no_follow(&dest, MAX_DRY_MASTER_BYTES).unwrap();
            type ObservedSwap = (Option<(u64, u64)>, PathBuf, (u64, u64));
            let observed: std::rc::Rc<std::cell::RefCell<Option<ObservedSwap>>> =
                std::rc::Rc::new(std::cell::RefCell::new(None));
            let refused_logged = std::rc::Rc::new(std::cell::Cell::new(false));
            let hook_fired = std::rc::Rc::new(std::cell::Cell::new(false));
            let hook_fired_cb = hook_fired.clone();
            let dir_cb = dir.clone();
            TEST_AFTER_EXCHANGE_BEFORE_VERIFY_HOOK.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move |sp: &Path| {
                    hook_fired_cb.set(true);
                    let tmp_x = dir_cb.join(".r33-p001-x.tmp");
                    fs::write(&tmp_x, indep_x).unwrap();
                    fs::rename(&tmp_x, sp).unwrap();
                }));
            });
            let obs_cb = observed.clone();
            let ref_cb = refused_logged.clone();
            let res = replace_atomic_checked_preimage_mode_with_full_wal(
                &dest,
                staged_b,
                0o600,
                a_stat,
                Some(a_sha.as_str()),
                |_, _| Ok(()),
                move |st_id, sp, disp_id| {
                    *obs_cb.borrow_mut() = Some((st_id, sp.to_path_buf(), disp_id));
                    Ok(())
                },
                move |_, _| {
                    ref_cb.set(true);
                    Ok(())
                },
            );
            TEST_AFTER_EXCHANGE_BEFORE_VERIFY_HOOK.with(|cell| {
                *cell.borrow_mut() = None;
            });
            if hook_fired.get() {
                res.expect_err("R32 P0-01: replaced swap sibling must fail loudly!");
                let obs = observed
                    .borrow()
                    .clone()
                    .expect("R32 P0-01: on_displaced_observed MUST fire BEFORE hook!");
                assert_eq!(
                    obs.2, a_id,
                    "R32 P0-01: observed displaced ID must equal A!"
                );
                assert!(
                    refused_logged.get(),
                    "R32 P0-01: before_verified_displaced_unlink MUST fire on live refusal!"
                );
                assert_eq!(fs::read(&dest).unwrap(), staged_b);
                assert_eq!(fs::read(&obs.1).unwrap(), indep_x);
            }
        }

        // 2. R32 P0-03: Directory fsync runs strictly BEFORE `Disposed` on restore paths — when
        //    `TEST_FSYNC_DIR_FAIL_ONCE` fails the restore dir-fsync, `Disposed` MUST NOT be emitted!
        {
            let target = dir.join("r33-p003-sync-before-disposed.md");
            let orig = b"ORIG_SYNC_BEFORE_DISPOSED_R33";
            fs::write(&target, orig).unwrap();
            let orig_id = stat_dev_ino_no_follow(&target).unwrap();
            let mut phases: Vec<QuarantineDetachPhase> = Vec::new();
            let gate_fail_and_arm_sync = || -> Result<bool> {
                TEST_FSYNC_DIR_FAIL_ONCE.set(true);
                bail!("injected verification error to force restore path")
            };
            let err = unlink_in_dir_fd_if_dev_ino_and_sha_inner_phases(
                &target,
                orig_id,
                Some(&sha256::hex_bytes(orig)),
                MAX_DRY_MASTER_BYTES,
                |_, phase| {
                    phases.push(phase);
                    Ok(())
                },
                VerifyUnlinkHooks {
                    pre_commit_gate: Some(&gate_fail_and_arm_sync),
                    ..Default::default()
                },
            )
            .expect_err("R32 P0-03: restore dir-fsync failure must fail loudly!");
            TEST_FSYNC_DIR_FAIL_ONCE.set(false);
            assert!(
                format!("{err:#}").contains("failed syncing parent dir"),
                "expected dir-fsync failure diagnostic, got: {err:#}"
            );
            assert_eq!(
                phases,
                vec![
                    QuarantineDetachPhase::BeforeDetach,
                    QuarantineDetachPhase::DetachSucceeded {
                        detached_dev_ino: orig_id,
                    },
                ],
                "R32 P0-03: Disposed MUST NOT be recorded when restore directory fsync fails!"
            );
            assert_eq!(fs::read(&target).unwrap(), orig);
            assert_eq!(stat_dev_ino_no_follow(&target), Some(orig_id));
        }

        // 3. R32 P0-04: Concurrent replacement of `target` during `BeforeDetach` WAL callback MUST
        //    emit `DetachFailed`, return `Ok(false)`, leave replacement `D` intact at `target`, and
        //    NEVER create `q_path`!
        {
            let target = dir.join("r33-p004-pre-detach-race.md");
            let orig = b"ORIG_BEFORE_DETACH_RACE_R33";
            let writer_d = b"CONCURRENT_WRITER_D_DURING_WAL_R33";
            fs::write(&target, orig).unwrap();
            let orig_id = stat_dev_ino_no_follow(&target).unwrap();
            let q_seen: std::cell::RefCell<Option<PathBuf>> = std::cell::RefCell::new(None);
            let mut phases: Vec<QuarantineDetachPhase> = Vec::new();
            let removed = unlink_in_dir_fd_if_dev_ino_and_sha_with_wal_phases(
                &target,
                orig_id,
                Some(&sha256::hex_bytes(orig)),
                |q_p, phase| {
                    phases.push(phase);
                    if phase == QuarantineDetachPhase::BeforeDetach {
                        *q_seen.borrow_mut() = Some(q_p.to_path_buf());
                        let tmp_d = dir.join(".r33-p004-d.tmp");
                        fs::write(&tmp_d, writer_d).unwrap();
                        fs::rename(&tmp_d, &target).unwrap();
                    }
                    Ok(())
                },
            )
            .expect("R32 P0-04: replacement during BeforeDetach WAL must abort cleanly!");
            assert!(!removed);
            assert_eq!(
                phases,
                vec![
                    QuarantineDetachPhase::BeforeDetach,
                    QuarantineDetachPhase::DetachFailed,
                ],
                "R32 P0-04: pre-detach replacement MUST emit DetachFailed!"
            );
            assert_eq!(fs::read(&target).unwrap(), writer_d);
            assert!(
                !q_seen.borrow().as_ref().unwrap().exists(),
                "R32 P0-04: concurrent writer D must NEVER be detached to q_path!"
            );
        }

        // 4. R32 P0-05: Unified zero-link rescue controls:
        //    (a) Unchanged zero-link original when `.iso` replaced by `X` returns
        //        `MismatchBeforeUnlink` + `AlreadyDisposed` and fabricates ZERO `.recovered-edit-*`!
        //    (b) Late post-hash zero-link edit (in `post_iso_hash_hook`!) rescues mutated bytes!
        //    (c) `TEST_RESCUE_TMP_REPLACE_HOOK` replacing `.rescue-tmp-*` with rogue bytes refuses
        //        publishing rogue temp and retries cleanly with the still-open held FD!
        {
            let sub = dir.join("p005-rescue");
            fs::create_dir_all(&sub).unwrap();
            let dir_fd = open_dir_fd_contained(&sub, None, false).unwrap();

            // (a) Unchanged zero-link original:
            let t_unch = sub.join("r33-unchanged.md");
            let qname_u = ".r33-unchanged.md.rm-0001";
            let qpath_u = sub.join(qname_u);
            let iso_u = iso_sibling_path_for(&qpath_u).unwrap();
            let orig_u = b"UNCHANGED_FAILED_PUB_R33";
            let indep_x = b"INDEP_X_OVER_ISO_UNCH_R33";
            fs::write(&qpath_u, orig_u).unwrap();
            let u_id = stat_dev_ino_no_follow(&qpath_u).unwrap();
            let iso_u_cb = iso_u.clone();
            let sub_cb = sub.clone();
            let replace_iso_unch = || {
                let tmp_x = sub_cb.join(".r33-unch-x.tmp");
                fs::write(&tmp_x, indep_x).unwrap();
                fs::rename(&tmp_x, &iso_u_cb).unwrap();
            };
            let q_u_c = CString::new(qname_u).unwrap();
            let t_u_c = CString::new("r33-unchanged.md").unwrap();
            let (out_u, loc_u) = verify_and_unlink_regular_held_fd_detailed(
                dir_fd.as_raw_fd(),
                &q_u_c,
                Some(&t_u_c),
                short_sibling_prefix("r33-unchanged.md"),
                Some(u_id),
                None,
                &sha256::hex_bytes(orig_u),
                MAX_DRY_MASTER_BYTES,
                1,
                VerifyUnlinkHooks {
                    after_iso_verify_before_hash_hook: Some(&replace_iso_unch),
                    ..Default::default()
                },
            )
            .expect("R32 P0-05(a): unchanged zero-link original must return cleanly!");
            assert_eq!(out_u, VerifyUnlinkOutcome::MismatchBeforeUnlink);
            assert_eq!(loc_u, VerifyUnlinkLocation::AlreadyDisposed);
            assert!(
                !t_unch.exists(),
                "R32 P0-05(a): unchanged zero-link original MUST NOT be republished into target!"
            );
            assert_eq!(fs::read(&iso_u).unwrap(), indep_x);
            let any_rescue_file = fs::read_dir(&sub)
                .unwrap()
                .filter_map(|e| e.ok())
                .any(|e| e.file_name().to_string_lossy().contains(".recovered-edit-"));
            assert!(
                !any_rescue_file,
                "R32 P0-05(a): unchanged zero-link original MUST fabricate ZERO .recovered-edit-* files!"
            );

            // (b) + (c) Late post-hash zero-link edit + `TEST_RESCUE_TMP_REPLACE_HOOK` rogue temp!
            let t_late = sub.join("r33-late-edit.md");
            let qname_l = ".r33-late-edit.md.rm-0002";
            let qpath_l = sub.join(qname_l);
            let iso_l = iso_sibling_path_for(&qpath_l).unwrap();
            let orig_l = b"ORIG_BEFORE_LATE_EDIT_R33";
            let mutated_l = b"GENUINE_LATE_EDIT_RESCUED_R33";
            let indep_x2 = b"INDEP_X_LATE_ISO_R33";
            let rogue_tmp = b"ROGUE_TMP_REPLACEMENT_MUST_NEVER_PUBLISH_R33";
            fs::write(&qpath_l, orig_l).unwrap();
            let l_id = stat_dev_ino_no_follow(&qpath_l).unwrap();
            // Pre-open writable handle for Linux lease safety (`R32` §5):
            let w_late =
                std::cell::RefCell::new(fs::OpenOptions::new().write(true).open(&qpath_l).unwrap());
            let iso_l_cb = iso_l.clone();
            let sub_cb2 = sub.clone();
            let late_edit_and_replace_iso = || {
                let mut f = w_late.borrow_mut();
                f.set_len(0).unwrap();
                f.seek(SeekFrom::Start(0)).unwrap();
                f.write_all(mutated_l).unwrap();
                f.sync_all().unwrap();
                let tmp_x = sub_cb2.join(".r33-late-x.tmp");
                fs::write(&tmp_x, indep_x2).unwrap();
                fs::rename(&tmp_x, &iso_l_cb).unwrap();
            };
            let rogue_replaced_once = std::rc::Rc::new(std::cell::Cell::new(false));
            let rogue_flag_cb = rogue_replaced_once.clone();
            let sub_cb3 = sub.clone();
            TEST_RESCUE_TMP_REPLACE_HOOK.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move |tmp_name: &Path| {
                    if !rogue_flag_cb.replace(true) {
                        let rogue_src = sub_cb3.join(".r33-rogue-src.tmp");
                        fs::write(&rogue_src, rogue_tmp).unwrap();
                        fs::rename(&rogue_src, sub_cb3.join(tmp_name)).unwrap();
                    }
                }));
            });
            let q_l_c = CString::new(qname_l).unwrap();
            let t_l_c = CString::new("r33-late-edit.md").unwrap();
            let (out_l, loc_l) = verify_and_unlink_regular_held_fd_detailed(
                dir_fd.as_raw_fd(),
                &q_l_c,
                Some(&t_l_c),
                short_sibling_prefix("r33-late-edit.md"),
                Some(l_id),
                None,
                &sha256::hex_bytes(orig_l),
                MAX_DRY_MASTER_BYTES,
                1,
                VerifyUnlinkHooks {
                    skip_open_fd_check_for_test: true,
                    post_iso_hash_hook: Some(&late_edit_and_replace_iso),
                    ..Default::default()
                },
            )
            .expect("R32 P0-05(b/c): late zero-link edit with rogue temp retry must succeed!");
            TEST_RESCUE_TMP_REPLACE_HOOK.with(|cell| {
                *cell.borrow_mut() = None;
            });
            assert!(
                rogue_replaced_once.get(),
                "R32 P0-05(c): TEST_RESCUE_TMP_REPLACE_HOOK must have fired!"
            );
            assert_eq!(
                out_l,
                VerifyUnlinkOutcome::RescuedConcurrentEdit {
                    rescued_name: "r33-late-edit.md".to_string(),
                    lease_broken: false,
                }
            );
            assert_eq!(loc_l, VerifyUnlinkLocation::AlreadyDisposed);
            assert_eq!(
                fs::read(&t_late).unwrap(),
                mutated_l,
                "R32 P0-05(b/c): target MUST receive genuine late edit (NEVER rogue temp or X!)"
            );
            assert_eq!(fs::read(&iso_l).unwrap(), indep_x2);
        }

        // 5. R32 P1-01: ALL FOUR dual-occupancy rows in `reconcile_quarantine_unlink_full`:
        {
            // Row 1: `.rm-*` = X, `.rm-*.iso` = owned B
            let t1 = dir.join("r33-row1.md");
            let q1 = dir.join(".r33-row1.md.rm-0001");
            let iso1 = iso_sibling_path_for(&q1).unwrap();
            let b1 = b"ROW1_OWNED_B";
            let x1 = b"ROW1_FOREIGN_X";
            fs::write(&iso1, b1).unwrap();
            let b1_id = stat_dev_ino_no_follow(&iso1).unwrap();
            fs::set_permissions(&iso1, fs::Permissions::from_mode(0o400)).unwrap();
            fs::write(&q1, x1).unwrap();
            let mut p1 = Vec::new();
            reconcile_quarantine_unlink_full(
                &t1,
                &q1,
                b1_id,
                Some(&sha256::hex_bytes(b1)),
                false,
                &["r33"],
                Some(QuarantineDetachState::Detached),
                Some(b1_id),
                |ph| {
                    p1.push(ph);
                    Ok(())
                },
            )
            .unwrap();
            assert!(!iso1.exists() && !t1.exists() && fs::read(&q1).unwrap() == x1);
            assert_eq!(
                p1,
                vec![
                    QuarantineDetachPhase::PreUnlink {
                        detached_dev_ino: b1_id,
                    },
                    QuarantineDetachPhase::Disposed,
                ]
            );

            // Row 2 (previously wedged on EEXIST!): `.rm-*` = owned B, `.rm-*.iso` = foreign X
            let t2 = dir.join("r33-row2.md");
            let q2 = dir.join(".r33-row2.md.rm-0002");
            let iso2 = iso_sibling_path_for(&q2).unwrap();
            let b2 = b"ROW2_OWNED_B_IN_PRIMARY_RM";
            let x2 = b"ROW2_FOREIGN_X_IN_ISO";
            fs::write(&q2, b2).unwrap();
            let b2_id = stat_dev_ino_no_follow(&q2).unwrap();
            fs::write(&iso2, x2).unwrap();
            let mut p2 = Vec::new();
            reconcile_quarantine_unlink_full(
                &t2,
                &q2,
                b2_id,
                Some(&sha256::hex_bytes(b2)),
                false,
                &["r33"],
                Some(QuarantineDetachState::Detached),
                Some(b2_id),
                |ph| {
                    p2.push(ph);
                    Ok(())
                },
            )
            .expect(
                "R32 P1-01 Row 2: owned B at .rm-* + foreign X at .iso MUST reconcile via .iso2!",
            );
            assert!(!q2.exists() && !t2.exists() && !iso2_sibling_path_for(&q2).unwrap().exists());
            assert_eq!(
                fs::read(&iso2).unwrap(),
                x2,
                "R32 P1-01 Row 2: foreign X at .iso MUST stay completely untouched!"
            );
            assert_eq!(
                p2,
                vec![
                    QuarantineDetachPhase::PreUnlink {
                        detached_dev_ino: b2_id,
                    },
                    QuarantineDetachPhase::Disposed,
                ]
            );

            // Row 3: `.rm-*` = Absent, `.rm-*.iso` = foreign X (Detached(stale_b_id))
            let t3 = dir.join("r33-row3.md");
            let q3 = dir.join(".r33-row3.md.rm-0003");
            let iso3 = iso_sibling_path_for(&q3).unwrap();
            let x3 = b"ROW3_FOREIGN_X_ONLY_AT_ISO";
            fs::write(&iso3, x3).unwrap();
            let x3_id = stat_dev_ino_no_follow(&iso3).unwrap();
            reconcile_quarantine_unlink_full(
                &t3,
                &q3,
                (999_001, 999_002),
                Some(&sha256::hex_bytes(b"ROW3_OLD_B")),
                false,
                &["r33"],
                Some(QuarantineDetachState::Detached),
                Some((999_001, 999_002)),
                |_| Ok(()),
            )
            .unwrap();
            assert!(
                !q3.exists(),
                "R32 P1-01 Row 3: foreign X at .iso MUST NOT be renamed into .rm-*!"
            );
            assert_eq!(stat_dev_ino_no_follow(&iso3), Some(x3_id));
            assert_eq!(fs::read(&iso3).unwrap(), x3);

            // Row 4: `.rm-*` = unrelated shared inode X, `.rm-*.iso` = SAME unrelated inode X (`nlink == 2`)
            let t4 = dir.join("r33-row4.md");
            let q4 = dir.join(".r33-row4.md.rm-0004");
            let iso4 = iso_sibling_path_for(&q4).unwrap();
            let x4 = b"ROW4_SHARED_UNRELATED_INODE_X";
            fs::write(&q4, x4).unwrap();
            fs::hard_link(&q4, &iso4).unwrap();
            let x4_id = stat_dev_ino_no_follow(&q4).unwrap();
            assert_eq!(fs::symlink_metadata(&q4).unwrap().nlink(), 2);
            reconcile_quarantine_unlink_full(
                &t4,
                &q4,
                (999_003, 999_004),
                Some(&sha256::hex_bytes(b"ROW4_OLD_B")),
                false,
                &["r33"],
                Some(QuarantineDetachState::Detached),
                Some((999_003, 999_004)),
                |_| Ok(()),
            )
            .unwrap();
            assert_eq!(
                fs::symlink_metadata(&q4).unwrap().nlink(),
                2,
                "R32 P1-01 Row 4: unrelated shared-inode pair MUST NOT lose its .iso link!"
            );
            assert_eq!(stat_dev_ino_no_follow(&q4), Some(x4_id));
            assert_eq!(stat_dev_ino_no_follow(&iso4), Some(x4_id));
        }

        // 6. R32 P1-03: Compound post-unlink diagnostics:
        //    (a) Edited-content rescue + broken lease (`F_UNLCK`) + dir-fsync failure reports BOTH!
        //    (b) Post-unlink hash I/O error AFTER broken lease (`F_UNLCK`) reports BOTH!
        {
            let dir_fd = open_dir_fd_contained(&dir, None, false).unwrap();

            // (a) Edited-content + broken lease + dir-fsync failure:
            let ename = ".r33-edit-lease-sync.rm-0001";
            let epath = dir.join(ename);
            let e_orig = b"EDIT_LEASE_SYNC_ORIG_R33";
            let e_mut = b"EDIT_LEASE_SYNC_MUTATED_R33";
            fs::write(&epath, e_orig).unwrap();
            let e_id = stat_dev_ino_no_follow(&epath).unwrap();
            let w_edit =
                std::cell::RefCell::new(fs::OpenOptions::new().write(true).open(&epath).unwrap());
            let mutate_after_unlink_and_fail_sync = || {
                let mut f = w_edit.borrow_mut();
                f.set_len(0).unwrap();
                f.seek(SeekFrom::Start(0)).unwrap();
                f.write_all(e_mut).unwrap();
                f.sync_all().unwrap();
                TEST_FSYNC_DIR_FAIL_ONCE.set(true);
            };
            let e_c = CString::new(ename).unwrap();
            let (err_e, loc_e) = verify_and_unlink_regular_held_fd_detailed(
                dir_fd.as_raw_fd(),
                &e_c,
                None,
                short_sibling_prefix(ename),
                Some(e_id),
                None,
                &sha256::hex_bytes(e_orig),
                MAX_DRY_MASTER_BYTES,
                1,
                VerifyUnlinkHooks {
                    skip_open_fd_check_for_test: true,
                    inject_post_unlink_lease_result_for_test: Some(libc::F_UNLCK as libc::c_int),
                    after_unlink_before_lease_hook: Some(&mutate_after_unlink_and_fail_sync),
                    ..Default::default()
                },
            )
            .expect_err("R32 P1-03(a): edited rescue + broken lease + sync fail must fail loudly!");
            TEST_FSYNC_DIR_FAIL_ONCE.set(false);
            assert_eq!(loc_e, VerifyUnlinkLocation::AlreadyDisposed);
            let emsg = format!("{err_e:#}");
            assert!(
                emsg.contains("exclusive kernel write lease")
                    && emsg.contains("directory fsync failed"),
                "R32 P1-03(a): edited rescue sync failure MUST NOT mask broken lease! got: {emsg}"
            );

            // (b) Broken lease + post-unlink hash I/O error:
            let iname = ".r33-io-lease.rm-0002";
            let ipath = dir.join(iname);
            let i_orig = b"IO_AND_LEASE_ORIG_R33";
            fs::write(&ipath, i_orig).unwrap();
            let i_id = stat_dev_ino_no_follow(&ipath).unwrap();
            let i_c = CString::new(iname).unwrap();
            let (err_i, loc_i) = verify_and_unlink_regular_held_fd_detailed(
                dir_fd.as_raw_fd(),
                &i_c,
                None,
                short_sibling_prefix(iname),
                Some(i_id),
                None,
                &sha256::hex_bytes(i_orig),
                MAX_DRY_MASTER_BYTES,
                1,
                VerifyUnlinkHooks {
                    inject_post_unlink_lease_result_for_test: Some(libc::F_UNLCK as libc::c_int),
                    inject_post_unlink_io_err_for_test: true,
                    ..Default::default()
                },
            )
            .expect_err("R32 P1-03(b): post-unlink hash EIO after broken lease must fail loudly!");
            assert_eq!(loc_i, VerifyUnlinkLocation::AlreadyDisposed);
            let imsg = format!("{err_i:#}");
            assert!(
                imsg.contains("post-unlink I/O error")
                    && imsg.contains("exclusive kernel write lease"),
                "R32 P1-03(b): post-unlink I/O error MUST preserve broken lease diagnostic! got: {imsg}"
            );
        }

        // 7. R32 P0-02 / R33 §6A (non-vacuous!): Recovery
        //    `swap_back_displaced_if_dest_owned_strict_occupied_*` starts with a GENUINELY matching
        //    destination (`dest == expected_dest_bytes` with `dest_id == expected_dest_dev_ino`),
        //    passes the pre-exchange check, executes native exchange, then inside
        //    `TEST_AFTER_RECOVERY_EXCHANGE_BEFORE_VERIFY_HOOK` BOTH mutates the displaced file at
        //    `swap_p` in-place (triggering `MismatchBeforeUnlink` before `gate_logged`) AND
        //    replaces `dest` with subsequent writer `E` -> unconditionally asserts `hook_fired`,
        //    refuses reverse exchange over `E`, and preserves BOTH `E` and `mutated_b`!
        {
            let dest = dir.join("r33-p002-rec-rev.md");
            let swap_p = dir.join(".r33-p002-rec-rev.md.swap-0001");
            let owned_b = b"OWNED_DEST_B_MATCHING_PRECHECK_R34";
            let mutated_b = b"MUTATED_IN_PLACE_B_AT_SWAP_R34";
            let backup_a = b"RESTORED_BACKUP_A_IN_SWAP_R34";
            let writer_e = b"SUBSEQUENT_WRITER_E_MUST_NEVER_BE_DISPLACED";
            fs::write(&dest, owned_b).unwrap();
            fs::write(&swap_p, backup_a).unwrap();
            let b_id = stat_dev_ino_no_follow(&dest).unwrap();
            let a_id = stat_dev_ino_no_follow(&swap_p).unwrap();
            let hook_fired = std::rc::Rc::new(std::cell::Cell::new(false));
            let hook_fired_cb = hook_fired.clone();
            let dir_cb = dir.clone();
            let swap_cb = swap_p.clone();
            TEST_AFTER_RECOVERY_EXCHANGE_BEFORE_VERIFY_HOOK.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move |d: &Path| {
                    hook_fired_cb.set(true);
                    // Mutate `swap_p` IN-PLACE (keeping `b_id`!) so verify returns MismatchBeforeUnlink:
                    let mut f = fs::OpenOptions::new().write(true).open(&swap_cb).unwrap();
                    f.set_len(0).unwrap();
                    f.seek(SeekFrom::Start(0)).unwrap();
                    f.write_all(mutated_b).unwrap();
                    f.sync_all().unwrap();
                    // Simultaneously replace live `dest` with subsequent writer `E`:
                    let tmp_e = dir_cb.join(".r33-p002-e.tmp");
                    fs::write(&tmp_e, writer_e).unwrap();
                    fs::rename(&tmp_e, d).unwrap();
                }));
            });
            let backup_a_sha = sha256::hex_bytes(backup_a);
            let res = swap_back_displaced_if_dest_owned_strict_occupied_with_wal_and_disposition(
                &dest,
                &swap_p,
                Some(b_id),
                &sha256::hex_bytes(owned_b),
                a_id,
                Some((backup_a_sha.as_str(), 0o600)),
                "r33-p002",
                |_, _, _| Ok(()),
                || Ok(()),
            );
            TEST_AFTER_RECOVERY_EXCHANGE_BEFORE_VERIFY_HOOK.with(|cell| {
                *cell.borrow_mut() = None;
            });
            // Probe whether this filesystem supports native exchange so we NEVER pass vacuously!
            let probe_a = dir.join(".r34-ex-probe-a");
            let probe_b = dir.join(".r34-ex-probe-b");
            fs::write(&probe_a, b"a").unwrap();
            fs::write(&probe_b, b"b").unwrap();
            let probe_dir_fd = open_dir_fd_contained(&dir, None, false).unwrap();
            let pa_c = CString::new(".r34-ex-probe-a").unwrap();
            let pb_c = CString::new(".r34-ex-probe-b").unwrap();
            let fs_supports_exchange =
                atomic_exchange_in_dir_fd(probe_dir_fd.as_raw_fd(), &pa_c, &pb_c).is_ok();
            let _ = fs::remove_file(&probe_a);
            let _ = fs::remove_file(&probe_b);
            if fs_supports_exchange {
                assert!(
                    hook_fired.get(),
                    "R33 §6A: TEST_AFTER_RECOVERY_EXCHANGE_BEFORE_VERIFY_HOOK MUST execute on exchange-capable FS!"
                );
                let err = res.expect_err(
                    "R32 P0-02 / R33 §6A: recovery swap-back MUST refuse reverse exchange over writer E!",
                );
                assert!(
                    format!("{err:#}").contains("R32 P0-02"),
                    "expected R32 P0-02 refusal error, got: {err:#}"
                );
                assert_eq!(
                    fs::read(&dest).unwrap(),
                    writer_e,
                    "R32 P0-02: subsequent destination writer E MUST remain untouched at dest!"
                );
                assert_eq!(
                    fs::read(&swap_p).unwrap(),
                    mutated_b,
                    "R32 P0-02: displaced mutated B MUST remain preserved at swap_p!"
                );
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }

    /// Round-34 closure suite (`R33-P0-01` through `R33-P1-03`) in `archive.rs`.
    #[test]
    #[cfg(unix)]
    fn r34_archive_closure_all_blocking_and_high_controls() {
        use std::ffi::CString;
        use std::io::{Seek, SeekFrom, Write};
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::AsRawFd;

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "constant-r34-archive-{}-{nanos}",
            std::process::id(),
        ));
        fs::create_dir_all(&dir).unwrap();
        let dir_fd = open_dir_fd_contained(&dir, None, false).unwrap();

        // Check native exchange support explicitly so exchange assertions are NEVER vacuous!
        let fs_supports_exchange = {
            let pa = dir.join(".r34-probe-a");
            let pb = dir.join(".r34-probe-b");
            fs::write(&pa, b"a").unwrap();
            fs::write(&pb, b"b").unwrap();
            let pac = CString::new(".r34-probe-a").unwrap();
            let pbc = CString::new(".r34-probe-b").unwrap();
            let ok = atomic_exchange_in_dir_fd(dir_fd.as_raw_fd(), &pac, &pbc).is_ok();
            let _ = fs::remove_file(&pa);
            let _ = fs::remove_file(&pb);
            ok
        };

        // 1. R33-P0-01 (live): X replaces `.swap-*` BEFORE the first post-exchange `fstatat` ->
        //    `on_displaced_observed` NEVER fires, fails closed with `R33 P0-01`, preserving both!
        if fs_supports_exchange {
            let dest = dir.join("r34-p001-live.md");
            let orig_a = b"ORIG_A_R34_P001";
            let staged_b = b"STAGED_B_R34_P001";
            let indep_x = b"INDEP_X_BEFORE_STAT_R34";
            fs::write(&dest, orig_a).unwrap();
            let (a_sha, a_stat) =
                stat_and_hash_regular_file_no_follow(&dest, MAX_DRY_MASTER_BYTES).unwrap();
            let hook_fired = std::rc::Rc::new(std::cell::Cell::new(false));
            let swap_captured: std::rc::Rc<std::cell::RefCell<Option<PathBuf>>> =
                std::rc::Rc::new(std::cell::RefCell::new(None));
            let obs_called = std::rc::Rc::new(std::cell::Cell::new(false));
            let hook_cb = hook_fired.clone();
            let swap_cb = swap_captured.clone();
            let dir_cb = dir.clone();
            TEST_AFTER_EXCHANGE_BEFORE_STAT_HOOK.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move |sp: &Path| {
                    hook_cb.set(true);
                    *swap_cb.borrow_mut() = Some(sp.to_path_buf());
                    let tmp_x = dir_cb.join(".r34-p001-x.tmp");
                    fs::write(&tmp_x, indep_x).unwrap();
                    fs::rename(&tmp_x, sp).unwrap();
                }));
            });
            let obs_flag = obs_called.clone();
            let err = replace_atomic_checked_preimage_mode_with_full_wal(
                &dest,
                staged_b,
                0o600,
                a_stat,
                Some(a_sha.as_str()),
                |_, _| Ok(()),
                move |_, _, _| {
                    obs_flag.set(true);
                    Ok(())
                },
                |_, _| Ok(()),
            )
            .expect_err("R33 P0-01: X arriving before first post-exchange stat MUST fail closed!");
            TEST_AFTER_EXCHANGE_BEFORE_STAT_HOOK.with(|cell| *cell.borrow_mut() = None);
            assert!(hook_fired.get(), "R33 P0-01: pre-stat hook MUST fire!");
            assert!(
                !obs_called.get(),
                "R33 P0-01: on_displaced_observed MUST NOT record unverified X!"
            );
            assert!(
                format!("{err:#}").contains("R33 P0-01"),
                "expected R33 P0-01 error, got: {err:#}"
            );
            assert_eq!(fs::read(&dest).unwrap(), staged_b);
            let sp = swap_captured.borrow().clone().unwrap();
            assert_eq!(fs::read(&sp).unwrap(), indep_x);
        }

        // 2. R33-P0-02 (live + recovery):
        //    (a) Live: first reverse exchange restores mutated A to `dest`, then `X` replaces
        //        `swap_c` inside `TEST_AFTER_LIVE_REVERSE_EXCHANGE_HOOK` -> NO second reverse
        //        exchange runs, fails closed with `R33 P0-02`, preserving BOTH `mutated_a` & `X`!
        //    (b) Recovery: `X` replaces `swap_p` inside `TEST_AFTER_RECOVERY_EXCHANGE_BEFORE_STAT_HOOK`
        //        -> fails closed with `R33 P0-02`, preserving BOTH `backup_a` at `dest` & `X`!
        if fs_supports_exchange {
            // (a) Live:
            let dest = dir.join("r34-p002-live.md");
            let orig_a = b"ORIG_A_LIVE_REV_R34";
            let mutated_a = b"MUTATED_IN_PLACE_A_LIVE_REV_R34";
            let staged_b = b"STAGED_B_LIVE_REV_R34";
            let indep_x = b"INDEP_X_POST_REV_LIVE_R34";
            fs::write(&dest, orig_a).unwrap();
            let (a_sha, a_stat) =
                stat_and_hash_regular_file_no_follow(&dest, MAX_DRY_MASTER_BYTES).unwrap();
            let h1_fired = std::rc::Rc::new(std::cell::Cell::new(false));
            let h2_fired = std::rc::Rc::new(std::cell::Cell::new(false));
            let swap_cap: std::rc::Rc<std::cell::RefCell<Option<PathBuf>>> =
                std::rc::Rc::new(std::cell::RefCell::new(None));
            let h1_cb = h1_fired.clone();
            TEST_AFTER_EXCHANGE_BEFORE_VERIFY_HOOK.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move |sp: &Path| {
                    h1_cb.set(true);
                    // Mutate `A` IN-PLACE at `sp` (same inode!) to force first reverse exchange:
                    let mut f = fs::OpenOptions::new().write(true).open(sp).unwrap();
                    f.set_len(0).unwrap();
                    f.seek(SeekFrom::Start(0)).unwrap();
                    f.write_all(mutated_a).unwrap();
                    f.sync_all().unwrap();
                }));
            });
            let h2_cb = h2_fired.clone();
            let sc_cb = swap_cap.clone();
            let dir_cb = dir.clone();
            TEST_AFTER_LIVE_REVERSE_EXCHANGE_HOOK.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move |sp: &Path| {
                    h2_cb.set(true);
                    *sc_cb.borrow_mut() = Some(sp.to_path_buf());
                    let tmp_x = dir_cb.join(".r34-p002-x.tmp");
                    fs::write(&tmp_x, indep_x).unwrap();
                    fs::rename(&tmp_x, sp).unwrap();
                }));
            });
            let err_l = replace_atomic_checked_preimage_mode_with_full_wal(
                &dest,
                staged_b,
                0o600,
                a_stat,
                Some(a_sha.as_str()),
                |_, _| Ok(()),
                |_, _, _| Ok(()),
                |_, _| Ok(()),
            )
            .expect_err("R33 P0-02: post-reverse swap replacement MUST refuse second exchange!");
            TEST_AFTER_EXCHANGE_BEFORE_VERIFY_HOOK.with(|cell| *cell.borrow_mut() = None);
            TEST_AFTER_LIVE_REVERSE_EXCHANGE_HOOK.with(|cell| *cell.borrow_mut() = None);
            assert!(
                h1_fired.get() && h2_fired.get(),
                "R33 P0-02: BOTH live hooks MUST fire!"
            );
            assert!(
                format!("{err_l:#}").contains("R33 P0-02"),
                "expected R33 P0-02 refusal, got: {err_l:#}"
            );
            assert_eq!(
                fs::read(&dest).unwrap(),
                mutated_a,
                "R33 P0-02: dest MUST retain restored mutated_a (NEVER install X!)"
            );
            let sp = swap_cap.borrow().clone().unwrap();
            assert_eq!(fs::read(&sp).unwrap(), indep_x);

            // (b) Recovery pre-stat replacement:
            let dest_r = dir.join("r34-p002-rec-prestat.md");
            let swap_r = dir.join(".r34-p002-rec-prestat.md.swap-0001");
            let owned_b = b"OWNED_B_REC_PRESTAT_R34";
            let backup_a = b"BACKUP_A_REC_PRESTAT_R34";
            let indep_xr = b"INDEP_X_REC_PRESTAT_R34";
            fs::write(&dest_r, owned_b).unwrap();
            fs::write(&swap_r, backup_a).unwrap();
            let b_id = stat_dev_ino_no_follow(&dest_r).unwrap();
            let a_id = stat_dev_ino_no_follow(&swap_r).unwrap();
            let hr_fired = std::rc::Rc::new(std::cell::Cell::new(false));
            let hr_cb = hr_fired.clone();
            let dir_cb2 = dir.clone();
            TEST_AFTER_RECOVERY_EXCHANGE_BEFORE_STAT_HOOK.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move |sp: &Path| {
                    hr_cb.set(true);
                    let tmp_x = dir_cb2.join(".r34-p002-xr.tmp");
                    fs::write(&tmp_x, indep_xr).unwrap();
                    fs::rename(&tmp_x, sp).unwrap();
                }));
            });
            let a_sha = sha256::hex_bytes(backup_a);
            let err_r = swap_back_displaced_if_dest_owned_strict_occupied_with_wal_and_disposition(
                &dest_r,
                &swap_r,
                Some(b_id),
                &sha256::hex_bytes(owned_b),
                a_id,
                Some((a_sha.as_str(), 0o600)),
                "r34-p002",
                |_, _, _| Ok(()),
                || Ok(()),
            )
            .expect_err("R33 P0-02: X arriving before recovery pre-stat MUST fail closed!");
            TEST_AFTER_RECOVERY_EXCHANGE_BEFORE_STAT_HOOK.with(|cell| *cell.borrow_mut() = None);
            assert!(
                hr_fired.get(),
                "R33 P0-02: recovery pre-stat hook MUST fire!"
            );
            assert!(
                format!("{err_r:#}").contains("R33 P0-02"),
                "expected R33 P0-02 refusal, got: {err_r:#}"
            );
            assert_eq!(fs::read(&dest_r).unwrap(), backup_a);
            assert_eq!(fs::read(&swap_r).unwrap(), indep_xr);
        }

        // 3. R33-P0-03: Failed restore dir-fsync -> retry with absent quarantine + second injected
        //    dir-fsync failure MUST STILL refuse to emit `Disposed` -> third pass succeeds!
        //    Plus missing-parent `ENOENT` ancestor sync control!
        {
            let target = dir.join("r34-p003-restore-retry.md");
            let q_p = dir.join(".r34-p003-restore-retry.md.rm-0001");
            let orig_bytes = b"ORIG_B_EXPECTED_R34_P003";
            let edited_bytes = b"EDITED_DETACHED_CONTENT_R34_P003";
            fs::write(&q_p, edited_bytes).unwrap();
            let q_id = stat_dev_ino_no_follow(&q_p).unwrap();
            let orig_sha = sha256::hex_bytes(orig_bytes);

            // Pass 1: restores `q_p -> target`, then fails `fsync_dir_fd_strict`!
            let mut phases1 = Vec::new();
            TEST_FSYNC_DIR_FAIL_ONCE.set(true);
            let e1 = reconcile_quarantine_unlink_full(
                &target,
                &q_p,
                q_id,
                Some(&orig_sha),
                false,
                &["r34"],
                Some(QuarantineDetachState::Detached),
                Some(q_id),
                |ph| {
                    phases1.push(ph);
                    Ok(())
                },
            )
            .expect_err("R33 P0-03: Pass 1 restore dir-fsync failure MUST fail!");
            TEST_FSYNC_DIR_FAIL_ONCE.set(false);
            assert!(format!("{e1:#}").contains("fsync directory"));
            assert!(
                phases1.is_empty(),
                "R33 P0-03: Pass 1 MUST NOT emit Disposed!"
            );
            assert!(!q_p.exists() && fs::read(&target).unwrap() == edited_bytes);

            // Pass 2: quarantine is NOW ABSENT, arm `TEST_FSYNC_DIR_FAIL_ONCE` AGAIN!
            let mut phases2 = Vec::new();
            TEST_FSYNC_DIR_FAIL_ONCE.set(true);
            let e2 = reconcile_quarantine_unlink_full(
                &target,
                &q_p,
                q_id,
                Some(&orig_sha),
                false,
                &["r34"],
                Some(QuarantineDetachState::Detached),
                Some(q_id),
                |ph| {
                    phases2.push(ph);
                    Ok(())
                },
            )
            .expect_err(
                "R33 P0-03: Pass 2 absent-path dir-fsync failure MUST still block Disposed!",
            );
            TEST_FSYNC_DIR_FAIL_ONCE.set(false);
            assert!(format!("{e2:#}").contains("fsync directory"));
            assert!(
                phases2.is_empty(),
                "R33 P0-03: Pass 2 MUST NOT emit Disposed when absent-path dir-fsync fails!"
            );

            // Pass 3: normal sync -> syncs dir AND emits `Disposed` cleanly!
            let mut phases3 = Vec::new();
            reconcile_quarantine_unlink_full(
                &target,
                &q_p,
                q_id,
                Some(&orig_sha),
                false,
                &["r34"],
                Some(QuarantineDetachState::Detached),
                Some(q_id),
                |ph| {
                    phases3.push(ph);
                    Ok(())
                },
            )
            .expect("R33 P0-03: Pass 3 must sync dir and emit Disposed cleanly!");
            assert_eq!(phases3, vec![QuarantineDetachPhase::Disposed]);
            assert_eq!(fs::read(&target).unwrap(), edited_bytes);

            // Missing parent `ENOENT`: ancestor dir-fsync failure MUST block `Disposed`!
            let vanished_parent = dir.join("vanished-subdir-r34");
            let vanished_t = vanished_parent.join("doc.md");
            let vanished_q = vanished_parent.join(".doc.md.rm-0001");
            let mut phases_mp = Vec::new();
            TEST_FSYNC_DIR_FAIL_ONCE.set(true);
            let err_mp = reconcile_quarantine_unlink_full(
                &vanished_t,
                &vanished_q,
                (910_001, 910_002),
                Some(&orig_sha),
                false,
                &["r34"],
                Some(QuarantineDetachState::Detached),
                Some((910_001, 910_002)),
                |ph| {
                    phases_mp.push(ph);
                    Ok(())
                },
            )
            .expect_err("R33 P0-03: missing-parent ancestor sync failure MUST block Disposed!");
            TEST_FSYNC_DIR_FAIL_ONCE.set(false);
            assert!(format!("{err_mp:#}").contains("R33 P0-03"));
            assert!(phases_mp.is_empty());
            reconcile_quarantine_unlink_full(
                &vanished_t,
                &vanished_q,
                (910_001, 910_002),
                Some(&orig_sha),
                false,
                &["r34"],
                Some(QuarantineDetachState::Detached),
                Some((910_001, 910_002)),
                |ph| {
                    phases_mp.push(ph);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(phases_mp, vec![QuarantineDetachPhase::Disposed]);
        }

        // 4. R33-P0-04:
        //    (a) Unsupported-FS forward fallback where X replaces `q_c` BEFORE the first post-move
        //        `fstatat` -> fails closed with `R33 P0-04`, leaving `dest` vacant (NEVER installs X!)
        //    (b) `QuarantineDetachState::Unlinking` with reused inode holding mismatched content ->
        //        fails closed with `R33 P0-04`, leaving vacant `target` vacant!
        {
            // (a) Forward fallback pre-stat replacement:
            let dest_fb = dir.join("r34-p004-fb.md");
            let orig_fb = b"ORIG_FB_R34_P004";
            let staged_fb = b"STAGED_FB_R34_P004";
            let indep_x = b"INDEP_X_BEFORE_FB_STAT_R34";
            fs::write(&dest_fb, orig_fb).unwrap();
            let (fb_sha, fb_stat) =
                stat_and_hash_regular_file_no_follow(&dest_fb, MAX_DRY_MASTER_BYTES).unwrap();
            let fb_hook_fired = std::rc::Rc::new(std::cell::Cell::new(false));
            let fb_q_cap: std::rc::Rc<std::cell::RefCell<Option<PathBuf>>> =
                std::rc::Rc::new(std::cell::RefCell::new(None));
            let fb_cb = fb_hook_fired.clone();
            let fq_cb = fb_q_cap.clone();
            let dir_cb = dir.clone();
            TEST_AFTER_FALLBACK_QUARANTINE_BEFORE_STAT_HOOK.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move |qp: &Path| {
                    fb_cb.set(true);
                    *fq_cb.borrow_mut() = Some(qp.to_path_buf());
                    let tmp_x = dir_cb.join(".r34-p004-fb-x.tmp");
                    fs::write(&tmp_x, indep_x).unwrap();
                    fs::rename(&tmp_x, qp).unwrap();
                }));
            });
            TEST_FORCE_EXCHANGE_UNSUPPORTED_COUNT.set(1);
            let err_fb = replace_atomic_checked_preimage_mode_with_full_wal(
                &dest_fb,
                staged_fb,
                0o600,
                fb_stat,
                Some(fb_sha.as_str()),
                |_, _| Ok(()),
                |_, _, _| Ok(()),
                |_, _| Ok(()),
            )
            .expect_err("R33 P0-04: X arriving before fallback post-move stat MUST fail closed!");
            TEST_FORCE_EXCHANGE_UNSUPPORTED_COUNT.set(0);
            TEST_AFTER_FALLBACK_QUARANTINE_BEFORE_STAT_HOOK.with(|cell| *cell.borrow_mut() = None);
            assert!(
                fb_hook_fired.get(),
                "R33 P0-04: fallback pre-stat hook MUST fire!"
            );
            assert!(
                format!("{err_fb:#}").contains("R33 P0-04"),
                "expected R33 P0-04 error, got: {err_fb:#}"
            );
            assert!(
                !dest_fb.exists(),
                "R33 P0-04: unrelated X MUST NEVER be restored into vacant dest_fb!"
            );
            let qp = fb_q_cap.borrow().clone().unwrap();
            assert_eq!(fs::read(&qp).unwrap(), indep_x);

            // (b) Stale `Unlinking` inode-reuse guard:
            let t_reuse = dir.join("r34-p004-reuse.md");
            let q_reuse = dir.join(".r34-p004-reuse.md.rm-0001");
            let reused_u = b"UNRELATED_REUSED_INODE_U_R34";
            fs::write(&q_reuse, reused_u).unwrap();
            let u_id = stat_dev_ino_no_follow(&q_reuse).unwrap();
            let err_u = reconcile_quarantine_unlink_full(
                &t_reuse,
                &q_reuse,
                u_id,
                Some(&sha256::hex_bytes(b"ORIGINAL_UNLINKED_B_BYTES")),
                false,
                &["r34"],
                Some(QuarantineDetachState::Unlinking),
                Some(u_id),
                |_| Ok(()),
            )
            .expect_err(
                "R33 P0-04: Unlinking record with reused inode digest mismatch MUST fail closed!",
            );
            assert!(
                format!("{err_u:#}").contains("R33 P0-04"),
                "expected R33 P0-04 error, got: {err_u:#}"
            );
            assert!(
                !t_reuse.exists(),
                "R33 P0-04: reused inode U MUST NEVER be promoted into vacant target!"
            );
            assert_eq!(fs::read(&q_reuse).unwrap(), reused_u);
        }

        // 5. R33-P0-05 & R33-P1-03:
        //    (a) Zero-link edited content + second `pre_commit_gate` Ok(false) -> rescues edit!
        //    (b) Zero-link edited content + second `pre_commit_gate` Err -> rescues edit AND keeps Err!
        //    (c) Zero-link edited content + final `unlinkat` ENOENT -> rescues edit!
        //    (d) Late rescue-temp replacement AFTER `tmp_still_pinned` and BEFORE `rename_noreplace`
        //        -> post-publication identity check catches it, retries, and rescues real edited bytes!
        //    (e) Post-unlink lease break during edited rescue via `unlink_in_dir_fd_if_dev_ino_and_sha_inner_phases`
        //        surfaces BOTH rescued filename AND broken lease!
        {
            // (a) Second `pre_commit_gate` Ok(false) + zero-link edit:
            let ta = dir.join("r34-p005-gate-false.md");
            let qa_name = ".r34-p005-gate-false.md.rm-0001";
            let qa = dir.join(qa_name);
            let orig_a = b"ORIG_GATE_FALSE_R34";
            let edit_a = b"EDITED_ZERO_LINK_GATE_FALSE_R34";
            fs::write(&qa, orig_a).unwrap();
            let qa_id = stat_dev_ino_no_follow(&qa).unwrap();
            let wa = std::cell::RefCell::new(fs::OpenOptions::new().write(true).open(&qa).unwrap());
            let iso_a = iso_sibling_path_for(&qa).unwrap();
            let calls_a = std::cell::Cell::new(0usize);
            let gate_false_after_zero_link = || -> Result<bool> {
                let n = calls_a.get() + 1;
                calls_a.set(n);
                if n >= 2 {
                    let mut f = wa.borrow_mut();
                    f.set_len(0).unwrap();
                    f.seek(SeekFrom::Start(0)).unwrap();
                    f.write_all(edit_a).unwrap();
                    f.sync_all().unwrap();
                    fs::remove_file(&iso_a).unwrap();
                    return Ok(false);
                }
                Ok(true)
            };
            let qa_c = CString::new(qa_name).unwrap();
            let ta_c = CString::new("r34-p005-gate-false.md").unwrap();
            let (out_a, loc_a) = verify_and_unlink_regular_held_fd_detailed(
                dir_fd.as_raw_fd(),
                &qa_c,
                Some(&ta_c),
                short_sibling_prefix("r34-p005-gate-false.md"),
                Some(qa_id),
                None,
                &sha256::hex_bytes(orig_a),
                MAX_DRY_MASTER_BYTES,
                1,
                VerifyUnlinkHooks {
                    skip_open_fd_check_for_test: true,
                    pre_commit_gate: Some(&gate_false_after_zero_link),
                    ..Default::default()
                },
            )
            .expect("R33 P0-05(a): zero-link edit on gate Ok(false) must rescue cleanly!");
            assert_eq!(loc_a, VerifyUnlinkLocation::AlreadyDisposed);
            assert_eq!(
                out_a,
                VerifyUnlinkOutcome::RescuedConcurrentEdit {
                    rescued_name: "r34-p005-gate-false.md".to_string(),
                    lease_broken: false,
                }
            );
            assert_eq!(fs::read(&ta).unwrap(), edit_a);

            // (b) Second `pre_commit_gate` Err + zero-link edit:
            let tb = dir.join("r34-p005-gate-err.md");
            let qb_name = ".r34-p005-gate-err.md.rm-0001";
            let qb = dir.join(qb_name);
            let orig_b = b"ORIG_GATE_ERR_R34";
            let edit_b = b"EDITED_ZERO_LINK_GATE_ERR_R34";
            fs::write(&qb, orig_b).unwrap();
            let qb_id = stat_dev_ino_no_follow(&qb).unwrap();
            let wb = std::cell::RefCell::new(fs::OpenOptions::new().write(true).open(&qb).unwrap());
            let iso_b = iso_sibling_path_for(&qb).unwrap();
            let calls_b = std::cell::Cell::new(0usize);
            let gate_err_after_zero_link = || -> Result<bool> {
                let n = calls_b.get() + 1;
                calls_b.set(n);
                if n >= 2 {
                    let mut f = wb.borrow_mut();
                    f.set_len(0).unwrap();
                    f.seek(SeekFrom::Start(0)).unwrap();
                    f.write_all(edit_b).unwrap();
                    f.sync_all().unwrap();
                    fs::remove_file(&iso_b).unwrap();
                    bail!("injected second gate failure R34");
                }
                Ok(true)
            };
            let qb_c = CString::new(qb_name).unwrap();
            let tb_c = CString::new("r34-p005-gate-err.md").unwrap();
            let (err_b, loc_b) = verify_and_unlink_regular_held_fd_detailed(
                dir_fd.as_raw_fd(),
                &qb_c,
                Some(&tb_c),
                short_sibling_prefix("r34-p005-gate-err.md"),
                Some(qb_id),
                None,
                &sha256::hex_bytes(orig_b),
                MAX_DRY_MASTER_BYTES,
                1,
                VerifyUnlinkHooks {
                    skip_open_fd_check_for_test: true,
                    pre_commit_gate: Some(&gate_err_after_zero_link),
                    ..Default::default()
                },
            )
            .expect_err("R33 P0-05(b): gate Err MUST still propagate after rescuing edit!");
            assert_eq!(loc_b, VerifyUnlinkLocation::AlreadyDisposed);
            let bmsg = format!("{err_b:#}");
            assert!(
                bmsg.contains("injected second gate failure R34")
                    && bmsg.contains("r34-p005-gate-err.md"),
                "R33 P0-05(b): Err must retain BOTH gate error AND rescued filename, got: {bmsg}"
            );
            assert_eq!(fs::read(&tb).unwrap(), edit_b);

            // (c) Final `unlinkat` ENOENT + zero-link edit:
            let tc = dir.join("r34-p005-unlink-enoent.md");
            let qc_name = ".r34-p005-unlink-enoent.md.rm-0001";
            let qc = dir.join(qc_name);
            let orig_c = b"ORIG_UNLINK_ENOENT_R34";
            let edit_c = b"EDITED_ZERO_LINK_UNLINK_ENOENT_R34";
            fs::write(&qc, orig_c).unwrap();
            let qc_id = stat_dev_ino_no_follow(&qc).unwrap();
            let wc = std::cell::RefCell::new(fs::OpenOptions::new().write(true).open(&qc).unwrap());
            let iso_c_path = iso_sibling_path_for(&qc).unwrap();
            let edit_and_remove_before_unlink = || {
                let mut f = wc.borrow_mut();
                f.set_len(0).unwrap();
                f.seek(SeekFrom::Start(0)).unwrap();
                f.write_all(edit_c).unwrap();
                f.sync_all().unwrap();
                fs::remove_file(&iso_c_path).unwrap();
            };
            let qc_c = CString::new(qc_name).unwrap();
            let tc_c = CString::new("r34-p005-unlink-enoent.md").unwrap();
            let (out_c, loc_c) = verify_and_unlink_regular_held_fd_detailed(
                dir_fd.as_raw_fd(),
                &qc_c,
                Some(&tc_c),
                short_sibling_prefix("r34-p005-unlink-enoent.md"),
                Some(qc_id),
                None,
                &sha256::hex_bytes(orig_c),
                MAX_DRY_MASTER_BYTES,
                1,
                VerifyUnlinkHooks {
                    skip_open_fd_check_for_test: true,
                    pre_unlink_raw_hook: Some(&edit_and_remove_before_unlink),
                    ..Default::default()
                },
            )
            .expect("R33 P0-05(c): zero-link edit before unlinkat ENOENT must rescue cleanly!");
            assert_eq!(loc_c, VerifyUnlinkLocation::AlreadyDisposed);
            assert_eq!(
                out_c,
                VerifyUnlinkOutcome::RescuedConcurrentEdit {
                    rescued_name: "r34-p005-unlink-enoent.md".to_string(),
                    lease_broken: false,
                }
            );
            assert_eq!(fs::read(&tc).unwrap(), edit_c);

            // (d) Rescue temp replaced STRICTLY AFTER `tmp_still_pinned` and BEFORE `rename_noreplace`:
            let td = dir.join("r34-p005-post-pub.md");
            let qd_name = ".r34-p005-post-pub.md.rm-0001";
            let qd = dir.join(qd_name);
            let orig_d = b"ORIG_POST_PUB_R34";
            let edit_d = b"GENUINE_EDITED_BYTES_POST_PUB_R34";
            let rogue_d = b"ROGUE_TMP_SWAPPED_BEFORE_RENAME_R34";
            fs::write(&qd, orig_d).unwrap();
            let qd_id = stat_dev_ino_no_follow(&qd).unwrap();
            let wd = std::cell::RefCell::new(fs::OpenOptions::new().write(true).open(&qd).unwrap());
            let iso_d_path = iso_sibling_path_for(&qd).unwrap();
            let late_edit_d = || {
                let mut f = wd.borrow_mut();
                f.set_len(0).unwrap();
                f.seek(SeekFrom::Start(0)).unwrap();
                f.write_all(edit_d).unwrap();
                f.sync_all().unwrap();
                fs::remove_file(&iso_d_path).unwrap();
            };
            let swapped_once = std::rc::Rc::new(std::cell::Cell::new(false));
            let sw_cb = swapped_once.clone();
            let dir_cb = dir.clone();
            TEST_RESCUE_AFTER_PRECHECK_BEFORE_RENAME_HOOK.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move |rel_tmp: &Path| {
                    if !sw_cb.replace(true) {
                        let rogue_src = dir_cb.join(".r34-rogue-late-src");
                        fs::write(&rogue_src, rogue_d).unwrap();
                        fs::rename(&rogue_src, dir_cb.join(rel_tmp)).unwrap();
                    }
                }));
            });
            let qd_c = CString::new(qd_name).unwrap();
            let td_c = CString::new("r34-p005-post-pub.md").unwrap();
            let (err_d, loc_d) = verify_and_unlink_regular_held_fd_detailed(
                dir_fd.as_raw_fd(),
                &qd_c,
                Some(&td_c),
                short_sibling_prefix("r34-p005-post-pub.md"),
                Some(qd_id),
                None,
                &sha256::hex_bytes(orig_d),
                MAX_DRY_MASTER_BYTES,
                1,
                VerifyUnlinkHooks {
                    skip_open_fd_check_for_test: true,
                    pre_unlink_raw_hook: Some(&late_edit_d),
                    ..Default::default()
                },
            )
            .expect_err("R33 P0-05(d): attempt 0rogue landed at target -> attempt 1 MUST rescue real edit to .recovered-edit-*!");
            TEST_RESCUE_AFTER_PRECHECK_BEFORE_RENAME_HOOK.with(|cell| *cell.borrow_mut() = None);
            assert!(swapped_once.get());
            assert_eq!(loc_d, VerifyUnlinkLocation::AlreadyDisposed);
            assert!(
                format!("{err_d:#}").contains(".recovered-edit-"),
                "R33 P0-05(d): retry must report rescued .recovered-edit-* sibling, got: {err_d:#}"
            );
            assert_eq!(
                fs::read(&td).unwrap(),
                rogue_d,
                "R33 P0-05(d): attempt 0 rogue swap occupied target so post-publication check detected mismatch and retried!"
            );
            // Verify our genuine `edit_d` bytes survived in a `.recovered-edit-*` sibling!
            let pfx_d = short_sibling_prefix("r34-p005-post-pub.md");
            let rescued_d = fs::read_dir(&dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .find(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with(&format!(".{pfx_d}.recovered-edit-")) && !n.contains("-tmp-"))
                })
                .expect("R33 P0-05(d): genuine edited bytes MUST be rescued to .recovered-edit-* on retry!");
            assert_eq!(fs::read(&rescued_d).unwrap(), edit_d);

            // (e) R33-P1-03: Edited rescue + broken lease via `unlink_in_dir_fd_if_dev_ino_and_sha_inner_phases`:
            let te = dir.join("r34-p103-lease-edit.md");
            let orig_e = b"ORIG_P103_LEASE_EDIT_R34";
            let edit_e = b"MUTATED_P103_LEASE_EDIT_R34";
            fs::write(&te, orig_e).unwrap();
            let te_id = stat_dev_ino_no_follow(&te).unwrap();
            let we = std::cell::RefCell::new(fs::OpenOptions::new().write(true).open(&te).unwrap());
            let mut_after_unlink = || {
                let mut f = we.borrow_mut();
                f.set_len(0).unwrap();
                f.seek(SeekFrom::Start(0)).unwrap();
                f.write_all(edit_e).unwrap();
                f.sync_all().unwrap();
            };
            #[allow(clippy::unnecessary_cast)]
            let sim_unlck = libc::F_UNLCK as libc::c_int;
            let err_e = unlink_in_dir_fd_if_dev_ino_and_sha_inner_phases(
                &te,
                te_id,
                Some(&sha256::hex_bytes(orig_e)),
                MAX_DRY_MASTER_BYTES,
                |_, _| Ok(()),
                VerifyUnlinkHooks {
                    skip_open_fd_check_for_test: true,
                    after_unlink_before_lease_hook: Some(&mut_after_unlink),
                    inject_post_unlink_lease_result_for_test: Some(sim_unlck),
                    ..Default::default()
                },
            )
            .expect_err(
                "R33 P1-03: edited rescue under broken lease MUST NOT silently drop lease status!",
            );
            let emsg = format!("{err_e:#}");
            assert!(
                emsg.contains("exclusive kernel write lease")
                    && emsg.contains("r34-p103-lease-edit.md"),
                "R33 P1-03: error must retain BOTH rescued location and broken lease, got: {emsg}"
            );
            assert_eq!(fs::read(&te).unwrap(), edit_e);
        }

        // 6. R33-P1-01: 3-link interrupted `.iso2` fallback `(T, Q, Q.iso2)` with `Q.iso = X`
        //    converges cleanly to `T` (`st_nlink == 1`) + untouched `X`, WHILE arbitrary 3rd-party
        //    hard link `(T, Q, EXTERNAL)` with `st_nlink == 3` STILL fails closed!
        {
            let t3 = dir.join("r34-p101-3link.md");
            let q3 = dir.join(".r34-p101-3link.md.rm-0001");
            let iso3 = iso_sibling_path_for(&q3).unwrap();
            let iso2_3 = iso2_sibling_path_for(&q3).unwrap();
            let owned_b = b"OWNED_B_THREE_LINK_R34";
            let foreign_x = b"FOREIGN_X_AT_PRIMARY_ISO_R34";
            fs::write(&t3, owned_b).unwrap();
            fs::hard_link(&t3, &q3).unwrap();
            fs::hard_link(&q3, &iso2_3).unwrap();
            fs::write(&iso3, foreign_x).unwrap();
            let b_id = stat_dev_ino_no_follow(&t3).unwrap();
            assert_eq!(fs::symlink_metadata(&t3).unwrap().nlink(), 3);
            let mut ph3 = Vec::new();
            reconcile_quarantine_unlink_full(
                &t3,
                &q3,
                b_id,
                Some(&sha256::hex_bytes(owned_b)),
                false,
                &["r34"],
                None,
                None,
                |ph| {
                    ph3.push(ph);
                    Ok(())
                },
            )
            .expect("R33 P1-01: exact 3-link (T, Q, Q.iso2) + foreign Q.iso MUST converge!");
            assert_eq!(fs::symlink_metadata(&t3).unwrap().nlink(), 1);
            assert_eq!(fs::read(&t3).unwrap(), owned_b);
            assert!(!q3.exists() && !iso2_3.exists());
            assert_eq!(fs::read(&iso3).unwrap(), foreign_x);
            assert!(ph3.contains(&QuarantineDetachPhase::Disposed));

            // Negative control: arbitrary 3rd-party hard link `(T, Q, EXTERNAL)` with `st_nlink == 3`:
            let t_ext = dir.join("r34-p101-ext3.md");
            let q_ext = dir.join(".r34-p101-ext3.md.rm-0001");
            let ext_link = dir.join("user-external-hardlink.md");
            let ext_bytes = b"USER_EXTERNAL_3RD_LINK_R34";
            fs::write(&t_ext, ext_bytes).unwrap();
            fs::hard_link(&t_ext, &q_ext).unwrap();
            fs::hard_link(&t_ext, &ext_link).unwrap();
            let ext_id = stat_dev_ino_no_follow(&t_ext).unwrap();
            assert_eq!(fs::symlink_metadata(&t_ext).unwrap().nlink(), 3);
            let removed_ext = unlink_restored_hardlink_alias_if_same_as_dest_with_disposition(
                &q_ext,
                &t_ext,
                ext_id,
                &sha256::hex_bytes(ext_bytes),
                None,
                || Ok(()),
            )
            .unwrap();
            assert!(
                !removed_ext,
                "R33 P1-01: arbitrary 3rd-party hard link MUST NOT be unlinked!"
            );
            assert_eq!(fs::symlink_metadata(&t_ext).unwrap().nlink(), 3);
            assert!(q_ext.exists() && ext_link.exists());
        }

        // 7. R33-P1-02: Legitimate `notes.iso-2026.md` filename succeeds; malformed regular-file
        //    SHA fails closed; declared-kind vs disk-kind contradiction fails closed WITHOUT restore!
        {
            // (a) Legitimate `.iso-` filename:
            let legit = dir.join("notes.iso-2026.md");
            let legit_bytes = b"LEGIT_ISO_DASH_FILENAME_R34";
            fs::write(&legit, legit_bytes).unwrap();
            let legit_id = stat_dev_ino_no_follow(&legit).unwrap();
            let removed = unlink_in_dir_fd_if_dev_ino_and_sha_with_wal_phases(
                &legit,
                legit_id,
                Some(&sha256::hex_bytes(legit_bytes)),
                |q_p, _| {
                    validate_quarantine_same_parent(&legit, q_p)?;
                    Ok(())
                },
            )
            .expect("R33 P1-02: legitimate filename notes.iso-2026.md MUST be accepted!");
            assert!(removed && !legit.exists());

            // (b) Malformed regular-file SHA rejected:
            let t_badsha = dir.join("r34-badsha.md");
            let q_badsha = dir.join(".r34-badsha.md.rm-0001");
            let err_sha = reconcile_quarantine_unlink_full(
                &t_badsha,
                &q_badsha,
                (1, 2),
                Some("not-a-valid-hex-sha"),
                false,
                &["r34"],
                None,
                None,
                |_| Ok(()),
            )
            .expect_err("R33 P1-02: malformed regular-file expected_sha256 MUST fail closed!");
            assert!(format!("{err_sha:#}").contains("R33 P1-02"));

            // (c) File-kind contradiction: `expected_is_symlink = false` while disk entry is symlink:
            let t_kind1 = dir.join("r34-kind-sym.md");
            let q_kind1 = dir.join(".r34-kind-sym.md.rm-0001");
            std::os::unix::fs::symlink("/nonexistent/r34-target", &q_kind1).unwrap();
            let sym_id = stat_dev_ino_no_follow(&q_kind1).unwrap();
            let err_k1 = reconcile_quarantine_unlink_full(
                &t_kind1,
                &q_kind1,
                sym_id,
                Some(&sha256::hex_bytes(b"REGULAR_EXPECTED")),
                false,
                &["r34"],
                Some(QuarantineDetachState::Detached),
                Some(sym_id),
                |_| Ok(()),
            )
            .expect_err("R33 P1-02: regular-file intent on symlink MUST fail closed!");
            assert!(format!("{err_k1:#}").contains("R33 P1-02"));
            assert!(!t_kind1.exists() && fs::symlink_metadata(&q_kind1).is_ok());

            // (d) File-kind contradiction: `expected_is_symlink = true` while disk entry is regular:
            let t_kind2 = dir.join("r34-kind-reg.md");
            let q_kind2 = dir.join(".r34-kind-reg.md.rm-0001");
            fs::write(&q_kind2, b"REGULAR_FILE_NOT_SYMLINK").unwrap();
            let reg_id = stat_dev_ino_no_follow(&q_kind2).unwrap();
            let err_k2 = reconcile_quarantine_unlink_full(
                &t_kind2,
                &q_kind2,
                reg_id,
                None,
                true,
                &["r34"],
                Some(QuarantineDetachState::Detached),
                Some(reg_id),
                |_| Ok(()),
            )
            .expect_err("R33 P1-02: symlink intent on regular file MUST fail closed!");
            assert!(format!("{err_k2:#}").contains("R33 P1-02"));
            assert!(
                !t_kind2.exists() && fs::read(&q_kind2).unwrap() == b"REGULAR_FILE_NOT_SYMLINK"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
