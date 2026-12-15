//! Strictly read-only, strictly offline native agent substrate scanner.
//!
//! Powers `constant doctor --substrate [--workspace-root PATH] [--json]` and
//! `constant brain scan [--workspace-root PATH] [--json]`.
//!
//! Invariants:
//! - Writes ZERO bytes to disk and makes ZERO network calls.
//! - Spawns ZERO external subprocesses (reads `.git/config` directly).
//! - NEVER stores or emits raw credential/secret values (only counts).
//! - Explicitly surfaces read errors, parse errors, skipped symlinks, and depth limits
//!   so absence is never conflated with failure.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;

use crate::alembic::{self, formats, sha256};
use crate::brain::{RepoAnchor, RepoAnchorKind};
use crate::runtime::Runtime;
use crate::trail;

const CLAUDE_MEMORY_LINE_LIMIT: usize = 200;
const CLAUDE_MEMORY_BYTE_LIMIT: u64 = 25 * 1024;
const WORKSPACE_MAX_DEPTH: usize = 3;
const MAX_CONFIG_READ_BYTES: u64 = 16 * 1024 * 1024;
const MAX_LEDGER_READ_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MD_READ_BYTES: u64 = 4 * 1024 * 1024;
const MAX_GIT_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_RECORDED_ERRORS: usize = 50;

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
    ".turbo",
    ".cache",
    "__pycache__",
    "vendor",
];
const ZERO_BYTE_STUBS: &[&str] = &[
    ".roo",
    ".qwen",
    ".continue",
    ".factory",
    ".trae",
    ".junie",
    ".openhands",
    ".qoder",
    ".augment",
    ".codeium",
    ".tabnine",
    ".vibe",
    ".zencoder",
    ".forge",
    ".kode",
    ".bob",
    ".adal",
];
const DAEMON_KEYWORDS: &[&str] = &[
    "constant",
    "herdr",
    "claude",
    "codex",
    "gemini",
    "agy",
    "antigravity",
    "opencode",
    "ai-stats",
    "curiosity",
    "estate",
    "backup",
];
const AGENTS_ALLOWLIST_DIRS: &[&str] = &["skills", "references", "mcp", "rules"];
const AGENTS_ALLOWLIST_FILES: &[&str] = &[".skill-lock.json"];

#[derive(Clone, Debug, Serialize)]
pub struct SubstrateReport {
    pub schema: String,
    pub os: String,
    pub home: String,
    pub workspace_root: Option<String>,
    pub coverage: ScanCoverage,
    pub summary: SizeSummary,
    pub tier1_core: Tier1Core,
    pub tier2_wiring: Tier2Wiring,
    pub excluded: ExcludedSummary,
    pub outside_core_brain: WorkstationExtras,
    pub diagnostics: Vec<DiagnosticItem>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ScanCoverage {
    pub complete: bool,
    pub inspection_mode: String,
    pub read_error_count: usize,
    pub read_errors: Vec<String>,
    pub parse_error_count: usize,
    pub parse_errors: Vec<String>,
    pub skipped_links: usize,
    pub depth_limited: usize,
    pub native_inventory_errors: usize,
}

impl ScanCoverage {
    fn new() -> Self {
        Self {
            complete: true,
            inspection_mode: "metadata_only".to_string(),
            ..Self::default()
        }
    }

    fn record_read_error(&mut self, msg: impl Into<String>) {
        self.read_error_count += 1;
        if self.read_errors.len() < MAX_RECORDED_ERRORS {
            let safe = crate::term_safe(&alembic::redact_text(&msg.into()).0);
            self.read_errors.push(safe);
        }
    }

    fn record_parse_error(&mut self, msg: impl Into<String>) {
        self.parse_error_count += 1;
        if self.parse_errors.len() < MAX_RECORDED_ERRORS {
            let safe = crate::term_safe(&alembic::redact_text(&msg.into()).0);
            self.parse_errors.push(safe);
        }
    }

    fn finalize(&mut self) {
        self.complete = self.read_error_count == 0
            && self.parse_error_count == 0
            && self.skipped_links == 0
            && self.depth_limited == 0
            && self.native_inventory_errors == 0;
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct SizeSummary {
    pub tier1_core_non_snapshot_bytes: u64,
    pub constant_snapshots_bytes: u64,
    pub tier2_wiring_bytes: u64,
    pub portable_total_with_snapshots_bytes: u64,
    pub portable_total_without_snapshots_bytes: u64,
    pub reprintable_raw_transcripts_bytes: u64,
    pub excluded_caches_and_dbs_bytes: u64,
    pub total_observed_footprint_bytes: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct InstructionFileStat {
    pub runtime: String,
    pub path: String,
    pub exists: bool,
    pub bytes: u64,
    pub lines: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256_prefix: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ClaudeMemoryDirStat {
    pub slug: String,
    pub anchor: RepoAnchor,
    pub md_files: usize,
    pub bytes: u64,
    pub has_memory_index: bool,
    pub memory_index_lines: usize,
    pub memory_index_bytes: u64,
    pub over_startup_limit: bool,
    pub sibling_jsonl_count: usize,
    pub types: BTreeMap<String, usize>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ClaudeMemorySummary {
    pub project_dirs: usize,
    pub total_md_files: usize,
    pub total_bytes: u64,
    pub memory_index_count: usize,
    pub over_startup_limit_count: usize,
    pub git_anchored_dirs: usize,
    pub git_alias_dirs: usize,
    pub home_relative_dirs: usize,
    pub external_path_dirs: usize,
    pub orphaned_unbound_dirs: usize,
    pub ambiguous_slug_dirs: usize,
    pub dirs_without_sibling_jsonl: usize,
    pub files_without_sibling_jsonl: usize,
    pub type_counts: BTreeMap<String, usize>,
    pub dirs: Vec<ClaudeMemoryDirStat>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CodexMemoryStoreStat {
    pub path: String,
    pub exists: bool,
    pub total_bytes: u64,
    pub memory_summary_lines: usize,
    pub memory_summary_bytes: u64,
    pub memory_md_lines: usize,
    pub memory_md_bytes: u64,
    pub raw_memories_bytes: u64,
    pub rollout_summaries_count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct CodexMemorySummary {
    pub v1: CodexMemoryStoreStat,
    pub v2: CodexMemoryStoreStat,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct SessionSealStates {
    pub unseen: usize,
    pub trail_only: usize,
    pub snapshot_missing: usize,
    pub snapshot_present_unverified: usize,
    pub current: usize,
    pub changed: usize,
    pub unknown: usize,
}

impl SessionSealStates {
    fn add_assign(&mut self, other: &Self) {
        self.unseen += other.unseen;
        self.trail_only += other.trail_only;
        self.snapshot_missing += other.snapshot_missing;
        self.snapshot_present_unverified += other.snapshot_present_unverified;
        self.current += other.current;
        self.changed += other.changed;
        self.unknown += other.unknown;
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct PerRuntimeCoverage {
    pub runtime: String,
    pub status: String,
    pub physical_files: usize,
    pub unique_ids: usize,
    pub duplicate_id_files: usize,
    pub archived_files: usize,
    pub inventory_errors: usize,
    pub states: SessionSealStates,
}

#[derive(Clone, Debug, Serialize)]
pub struct NativeSessionCoverage {
    pub total_physical_files: usize,
    pub total_unique_ids: usize,
    pub total_duplicate_id_files: usize,
    pub states: SessionSealStates,
    pub per_runtime: Vec<PerRuntimeCoverage>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ConstantVaultIntegrity {
    pub snapshots_on_disk: usize,
    pub snapshots_bytes: u64,
    pub non_snapshot_files_in_vault: usize,
    pub trail_rows: usize,
    pub trail_parse_errors: usize,
    pub trail_distinct_snapshots: usize,
    pub trail_snapshots_present: usize,
    pub trail_snapshots_missing: usize,
    pub orphan_snapshots_on_disk: usize,
    pub trail_absolute_snapshot_paths: usize,
    pub trail_relative_snapshot_paths: usize,
    pub engrams_total: usize,
    pub engrams_parse_errors: usize,
    pub engrams_good_law: usize,
    pub engrams_dangling_ephemeral: usize,
    pub engrams_dangling_missing_chapter: usize,
    pub engrams_dangling_missing_snapshot: usize,
    pub engrams_good_law_dangling: usize,
    pub policy_exists: bool,
    pub native_sessions_detected: NativeSessionCoverage,
}

#[derive(Clone, Debug, Serialize)]
pub struct RepoLocalArtifactStat {
    pub anchor: RepoAnchor,
    pub git_ignore_status: String,
    pub convention_files: Vec<String>,
    pub local_prose_files: Vec<String>,
    pub has_settings_local: bool,
    pub settings_local_bytes: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Tier1Core {
    pub global_instructions: Vec<InstructionFileStat>,
    pub claude_memories: ClaudeMemorySummary,
    pub codex_memories: CodexMemorySummary,
    pub constant_vault: ConstantVaultIntegrity,
    pub repo_local_prose: Vec<RepoLocalArtifactStat>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ConfigInspectStat {
    pub runtime: String,
    pub label: String,
    pub path: String,
    pub exists: bool,
    pub status: String,
    pub bytes: u64,
    pub mcp_server_count: usize,
    pub mcp_servers: Vec<String>,
    pub secret_fields_detected: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct DirBucketStat {
    pub label: String,
    pub path: String,
    pub exists: bool,
    pub files: usize,
    pub bytes: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct SkillSymlinkStat {
    pub runtime: String,
    pub path: String,
    pub exists: bool,
    pub is_symlink: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub symlink_entries: usize,
    pub broken_entries: usize,
    pub broken: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct SkillsHubStat {
    pub root: String,
    pub exists: bool,
    pub skill_count: usize,
    pub allowlisted_bytes: u64,
    pub has_skill_lock: bool,
    pub runtime_links: Vec<SkillSymlinkStat>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Tier2Wiring {
    pub configs: Vec<ConfigInspectStat>,
    pub policy_and_hook_dirs: Vec<DirBucketStat>,
    pub repo_settings_local: Vec<RepoLocalArtifactStat>,
    pub skills_hub: SkillsHubStat,
    pub total_secret_fields_detected: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct ExcludedItem {
    pub label: String,
    pub path: String,
    pub bytes: u64,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ExcludedSummary {
    pub reprintable_raw_transcripts: Vec<ExcludedItem>,
    pub reauth_credentials: Vec<ExcludedItem>,
    pub unsafe_or_derived_dbs: Vec<ExcludedItem>,
    pub disposable_caches: Vec<ExcludedItem>,
    pub zero_byte_harness_stubs: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WorkstationExtras {
    pub multiplexers: Vec<DirBucketStat>,
    pub scheduled_daemons: Vec<String>,
    pub shell_and_git_files: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DiagnosticItem {
    pub code: String,
    pub severity: String,
    pub message: String,
}

/// Run a strictly read-only, offline scan of all native agent substrates on the current machine.
pub fn scan_substrate(workspace_root_override: Option<&Path>) -> Result<SubstrateReport> {
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .context("HOME is not set")?;
    let home_canon = fs::canonicalize(&home).unwrap_or_else(|_| home.clone());

    let workspace_root = match workspace_root_override {
        Some(explicit) => {
            let meta = fs::metadata(explicit).with_context(|| {
                format!(
                    "explicit --workspace-root does not exist or is unreadable: {}",
                    explicit.display()
                )
            })?;
            if !meta.is_dir() {
                bail!(
                    "explicit --workspace-root is not a directory: {}",
                    explicit.display()
                );
            }
            // Verify readability upfront so an unreadable explicit root never looks empty.
            fs::read_dir(explicit).with_context(|| {
                format!(
                    "explicit --workspace-root is not readable: {}",
                    explicit.display()
                )
            })?;
            Some(explicit.to_path_buf())
        }
        None => {
            let dev = home.join("dev");
            dev.is_dir().then_some(dev)
        }
    };

    let claude_root = formats::claude_root().unwrap_or_else(|_| home.join(".claude"));
    let codex_root = formats::codex_root().unwrap_or_else(|_| home.join(".codex"));
    let gemini_root = formats::gemini_root().unwrap_or_else(|_| home.join(".gemini"));
    let agy_root =
        formats::antigravity_root().unwrap_or_else(|_| gemini_root.join("antigravity-cli"));
    let opencode_data =
        formats::opencode_data_root().unwrap_or_else(|_| home.join(".local/share/opencode"));
    let opencode_cfg = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(|p| PathBuf::from(p).join("opencode"))
        .unwrap_or_else(|| home.join(".config").join("opencode"));
    let constant_root = home.join(".constant");
    let agents_root = home.join(".agents");

    let mut approved_roots = vec![home_canon.clone()];
    for extra in [
        workspace_root.as_deref(),
        Some(claude_root.as_path()),
        Some(codex_root.as_path()),
        Some(gemini_root.as_path()),
        Some(agy_root.as_path()),
        Some(opencode_data.as_path()),
        Some(opencode_cfg.as_path()),
    ]
    .into_iter()
    .flatten()
    {
        if let Ok(canon) = fs::canonicalize(extra)
            && !approved_roots.contains(&canon)
        {
            approved_roots.push(canon);
        }
    }

    let mut cov = ScanCoverage::new();

    // 1. Scan workspace repos first (read-only) so we can cross-match Claude slugs safely.
    let (workspace_repos, slug_to_anchors) = match workspace_root.as_deref() {
        Some(root) => scan_workspace_repos(root, &home, &approved_roots, &mut cov),
        None => (Vec::new(), HashMap::new()),
    };

    // 2. Tier 1 Core: Global Instructions (including Codex AGENTS.override.md if present)
    let mut global_instructions = vec![
        inspect_instruction(
            "claude",
            &claude_root.join("CLAUDE.md"),
            &approved_roots,
            &mut cov,
        ),
        inspect_instruction(
            "codex",
            &codex_root.join("AGENTS.md"),
            &approved_roots,
            &mut cov,
        ),
        inspect_instruction(
            "antigravity",
            &gemini_root.join("GEMINI.md"),
            &approved_roots,
            &mut cov,
        ),
        inspect_instruction(
            "opencode",
            &opencode_cfg.join("AGENTS.md"),
            &approved_roots,
            &mut cov,
        ),
    ];
    let codex_override = codex_root.join("AGENTS.override.md");
    if codex_override.exists() {
        global_instructions.push(inspect_instruction(
            "codex-override",
            &codex_override,
            &approved_roots,
            &mut cov,
        ));
    }

    // 3. Tier 1 Core: Claude Auto-Memories
    let claude_memories = scan_claude_memories(
        &claude_root,
        &home,
        &slug_to_anchors,
        &approved_roots,
        &mut cov,
    );

    // 4. Tier 1 Core: Codex Native Memories (v1 + v2)
    let codex_memories = CodexMemorySummary {
        v1: scan_codex_memory_dir(&codex_root.join("memories"), &approved_roots, &mut cov),
        v2: scan_codex_memory_dir(&codex_root.join("memories_v2"), &approved_roots, &mut cov),
    };

    // 5. Tier 1 Core: Constant Vault & Bidirectional Provenance + Native Coverage
    let constant_vault = scan_constant_vault(&constant_root, &approved_roots, &mut cov);

    let repo_local_prose: Vec<RepoLocalArtifactStat> = workspace_repos
        .iter()
        .filter(|r| !r.local_prose_files.is_empty())
        .cloned()
        .collect();
    let repo_settings_local: Vec<RepoLocalArtifactStat> = workspace_repos
        .iter()
        .filter(|r| r.has_settings_local)
        .cloned()
        .collect();

    // 6. Tier 2 Wiring: Native Generated Configs + Constant Policy (Explicit Approval)
    let claude_json_path = std::env::var_os("CLAUDE_CONFIG_DIR")
        .filter(|v| !v.is_empty())
        .map(|d| PathBuf::from(d).join(".claude.json"))
        .unwrap_or_else(|| home.join(".claude.json"));
    let mut configs = vec![
        inspect_json_config(
            "claude",
            "~/.claude.json (MCPs)",
            &claude_json_path,
            Some("mcpServers"),
            true,
            &approved_roots,
            &mut cov,
        ),
        inspect_json_config(
            "claude",
            "~/.claude/settings.json",
            &claude_root.join("settings.json"),
            None,
            false,
            &approved_roots,
            &mut cov,
        ),
        inspect_codex_toml_config(&codex_root.join("config.toml"), &approved_roots, &mut cov),
        inspect_json_config(
            "codex",
            "~/.codex/hooks.json",
            &codex_root.join("hooks.json"),
            None,
            false,
            &approved_roots,
            &mut cov,
        ),
        inspect_json_config(
            "antigravity",
            "~/.gemini/settings.json",
            &gemini_root.join("settings.json"),
            None,
            false,
            &approved_roots,
            &mut cov,
        ),
        inspect_json_config(
            "antigravity",
            "~/.gemini/config/mcp_config.json",
            &gemini_root.join("config").join("mcp_config.json"),
            Some("mcpServers"),
            false,
            &approved_roots,
            &mut cov,
        ),
        inspect_json_config(
            "antigravity",
            "~/.gemini/config/hooks.json",
            &gemini_root.join("config").join("hooks.json"),
            None,
            false,
            &approved_roots,
            &mut cov,
        ),
        inspect_json_config(
            "opencode",
            "~/.config/opencode/opencode.json",
            &opencode_cfg.join("opencode.json"),
            Some("mcp"),
            false,
            &approved_roots,
            &mut cov,
        ),
        inspect_json_config(
            "constant",
            "~/.constant/policy.json (hooks/guard)",
            &constant_root.join("policy.json"),
            None,
            false,
            &approved_roots,
            &mut cov,
        ),
    ];
    let legacy_agy_mcp = agy_root.join("mcp_config.json");
    if legacy_agy_mcp.exists() {
        configs.push(inspect_json_config(
            "antigravity",
            "~/.gemini/antigravity-cli/mcp (legacy)",
            &legacy_agy_mcp,
            Some("mcpServers"),
            false,
            &approved_roots,
            &mut cov,
        ));
    }
    let claude_desktop = claude_desktop_config_path(&home);
    if claude_desktop.exists() {
        configs.push(inspect_json_config(
            "claude-desktop",
            "Claude Desktop mcp config",
            &claude_desktop,
            Some("mcpServers"),
            false,
            &approved_roots,
            &mut cov,
        ));
    }

    let policy_and_hook_dirs = vec![
        inspect_dir_bucket("claude agents", &claude_root.join("agents"), &mut cov),
        inspect_dir_bucket("claude plans", &claude_root.join("plans"), &mut cov),
        inspect_dir_bucket("claude hooks", &claude_root.join("hooks"), &mut cov),
        inspect_dir_bucket(
            "codex rules (Starlark)",
            &codex_root.join("rules"),
            &mut cov,
        ),
    ];

    let skills_hub = scan_skills_hub(
        &agents_root,
        &claude_root,
        &codex_root,
        &gemini_root,
        &opencode_cfg,
        &mut cov,
    );
    let total_secret_fields_detected: usize =
        configs.iter().map(|c| c.secret_fields_detected).sum();

    // 7. Excluded & Safety Boundaries (sizing only — depth/links inside excluded caches don't degrade Core/Wiring coverage)
    let mut excluded_cov = ScanCoverage::new();
    let excluded = scan_excluded(
        &home,
        &claude_root,
        &codex_root,
        &gemini_root,
        &agy_root,
        &opencode_data,
        &constant_root,
        &mut excluded_cov,
    );

    // 8. Outside Core Brain (Workstation Extras — Reported Only)
    let outside_core_brain = scan_workstation_extras(&home, &mut excluded_cov);

    // 9. Logical Size Summary Math (`policy.json` is counted in Tier 2 Wiring, NOT Core)
    let instr_bytes: u64 = global_instructions.iter().map(|i| i.bytes).sum();
    let prose_override_bytes: u64 = repo_local_prose
        .iter()
        .filter_map(|r| r.anchor.local_path.as_deref())
        .map(|p| {
            let root = Path::new(p);
            ["CLAUDE.local.md", "AGENTS.override.md"]
                .iter()
                .map(|f| regular_file_size(&root.join(f)))
                .sum::<u64>()
        })
        .sum();
    let constant_meta_bytes: u64 = ["trail.jsonl", "engrams.jsonl"]
        .iter()
        .map(|f| regular_file_size(&constant_root.join(f)))
        .sum();
    let tier1_core_non_snapshot_bytes = instr_bytes
        + claude_memories.total_bytes
        + codex_memories.v1.total_bytes
        + codex_memories.v2.total_bytes
        + constant_meta_bytes
        + prose_override_bytes;
    let constant_snapshots_bytes = constant_vault.snapshots_bytes;

    let tier2_wiring_bytes: u64 = configs.iter().map(|c| c.bytes).sum::<u64>()
        + policy_and_hook_dirs.iter().map(|d| d.bytes).sum::<u64>()
        + repo_settings_local
            .iter()
            .map(|r| r.settings_local_bytes)
            .sum::<u64>()
        + skills_hub.allowlisted_bytes;

    let reprintable_raw_transcripts_bytes: u64 = excluded
        .reprintable_raw_transcripts
        .iter()
        .map(|e| e.bytes)
        .sum();
    let excluded_caches_and_dbs_bytes: u64 = excluded
        .unsafe_or_derived_dbs
        .iter()
        .chain(excluded.disposable_caches.iter())
        .chain(excluded.reauth_credentials.iter())
        .map(|e| e.bytes)
        .sum();
    let portable_total_without_snapshots_bytes = tier1_core_non_snapshot_bytes + tier2_wiring_bytes;
    let portable_total_with_snapshots_bytes =
        portable_total_without_snapshots_bytes + constant_snapshots_bytes;
    let total_observed_footprint_bytes = portable_total_with_snapshots_bytes
        + reprintable_raw_transcripts_bytes
        + excluded_caches_and_dbs_bytes;

    cov.finalize();

    let tier1_core = Tier1Core {
        global_instructions,
        claude_memories,
        codex_memories,
        constant_vault,
        repo_local_prose,
    };
    let tier2_wiring = Tier2Wiring {
        configs,
        policy_and_hook_dirs,
        repo_settings_local,
        skills_hub,
        total_secret_fields_detected,
    };

    // 10. Actionable Diagnostics
    let diagnostics = build_diagnostics(&cov, &tier1_core, &tier2_wiring, &excluded);

    Ok(SubstrateReport {
        schema: "constant-substrate/v1".to_string(),
        os: std::env::consts::OS.to_string(),
        home: home.display().to_string(),
        workspace_root: workspace_root.map(|p| p.display().to_string()),
        coverage: cov,
        summary: SizeSummary {
            tier1_core_non_snapshot_bytes,
            constant_snapshots_bytes,
            tier2_wiring_bytes,
            portable_total_with_snapshots_bytes,
            portable_total_without_snapshots_bytes,
            reprintable_raw_transcripts_bytes,
            excluded_caches_and_dbs_bytes,
            total_observed_footprint_bytes,
        },
        tier1_core,
        tier2_wiring,
        excluded,
        outside_core_brain,
        diagnostics,
    })
}

fn build_diagnostics(
    cov: &ScanCoverage,
    t1: &Tier1Core,
    t2: &Tier2Wiring,
    excluded: &ExcludedSummary,
) -> Vec<DiagnosticItem> {
    let mut out = Vec::new();

    if !cov.complete {
        out.push(DiagnosticItem {
            code: "scan.coverage_incomplete".to_string(),
            severity: "warn".to_string(),
            message: format!(
                "Substrate scan coverage is partial (read_errors={}, parse_errors={}, skipped_links={}, depth_limited={}, native_inventory_errors={}); do not treat missing items as proven absent.",
                cov.read_error_count,
                cov.parse_error_count,
                cov.skipped_links,
                cov.depth_limited,
                cov.native_inventory_errors,
            ),
        });
    }

    // 1. Instruction footprint skew (honest phrasing: size difference, not proven amnesia)
    let agy_lines = t1
        .global_instructions
        .iter()
        .find(|i| i.runtime == "antigravity")
        .map(|i| i.lines)
        .unwrap_or(0);
    let codex_sum_lines = t1
        .codex_memories
        .v1
        .memory_summary_lines
        .max(t1.codex_memories.v2.memory_summary_lines);
    if codex_sum_lines >= 40 && agy_lines < 20 {
        out.push(DiagnosticItem {
            code: "skew.instruction_size_gap".to_string(),
            severity: "info".to_string(),
            message: format!(
                "Global memory footprint varies sharply across CLIs: Codex memory_summary.md has {codex_sum_lines} lines and Claude has {} memory files, while Antigravity GEMINI.md has {agy_lines} lines.",
                t1.claude_memories.total_md_files
            ),
        });
    }

    // 2. Claude MEMORY.md startup truncation cliff (200 lines OR 25 KiB)
    if t1.claude_memories.over_startup_limit_count > 0 {
        out.push(DiagnosticItem {
            code: "claude.memory_index_over_limit".to_string(),
            severity: "warn".to_string(),
            message: format!(
                "{} Claude MEMORY.md file(s) exceed Claude's 200-line / 25 KiB startup truncation limit.",
                t1.claude_memories.over_startup_limit_count
            ),
        });
    }

    // 3. Orphaned / ambiguous Claude memory dirs
    if t1.claude_memories.orphaned_unbound_dirs > 0 {
        let recovered_without_jsonl = t1
            .claude_memories
            .dirs
            .iter()
            .filter(|d| d.sibling_jsonl_count == 0 && d.anchor.kind != RepoAnchorKind::Unbound)
            .count();
        let recovered_note = if recovered_without_jsonl > 0 {
            format!(
                "; {recovered_without_jsonl} other dir(s) without sibling .jsonl matched a live workspace slug"
            )
        } else {
            String::new()
        };
        let ambig_note = if t1.claude_memories.ambiguous_slug_dirs > 0 {
            format!(
                " ({} ambiguous slug collision(s) quarantined)",
                t1.claude_memories.ambiguous_slug_dirs
            )
        } else {
            String::new()
        };
        out.push(DiagnosticItem {
            code: "claude.orphaned_memory_dirs".to_string(),
            severity: "warn".to_string(),
            message: format!(
                "{} of {} Claude memory dir(s) have no verified live checkout{ambig_note} and will pack safely as `unbound:*` ({} dir(s) / {} file(s) lack sibling .jsonl transcripts{recovered_note}).",
                t1.claude_memories.orphaned_unbound_dirs,
                t1.claude_memories.project_dirs,
                t1.claude_memories.dirs_without_sibling_jsonl,
                t1.claude_memories.files_without_sibling_jsonl,
            ),
        });
    }

    // 4. Unresolved SSH alias git anchors
    if t1.claude_memories.git_alias_dirs > 0 {
        out.push(DiagnosticItem {
            code: "repo.unresolved_ssh_alias".to_string(),
            severity: "info".to_string(),
            message: format!(
                "{} Claude memory dir(s) anchor to a dotless SSH host alias (`git-alias:*`); cross-machine calibration will require local host mapping or root-commit corroboration.",
                t1.claude_memories.git_alias_dirs
            ),
        });
    }

    // 5. Repo-local `.claude/settings.local.json`
    if !t2.repo_settings_local.is_empty() {
        out.push(DiagnosticItem {
            code: "repo.local_settings_detected".to_string(),
            severity: "warn".to_string(),
            message: format!(
                "{} repo(s) contain `.claude/settings.local.json` (conventionally gitignored; git-ignore status unverified in metadata scan — captured in Tier 2 Wiring via repo_key).",
                t2.repo_settings_local.len()
            ),
        });
    }

    // 6. Constant vault bidirectional integrity & native session coverage
    let cv = &t1.constant_vault;
    let st = &cv.native_sessions_detected.states;
    let uncaptured = st.unseen + st.trail_only + st.snapshot_missing;
    if uncaptured > 0 {
        out.push(DiagnosticItem {
            code: "constant.unsealed_native_sessions".to_string(),
            severity: "warn".to_string(),
            message: format!(
                "{uncaptured} of {} unique native session ID(s) lack a verified-present Dry Master snapshot (unseen={}, trail_only={}, snapshot_missing={}, present_unverified={}; metadata-only scan does not verify source freshness).",
                cv.native_sessions_detected.total_unique_ids,
                st.unseen,
                st.trail_only,
                st.snapshot_missing,
                st.snapshot_present_unverified,
            ),
        });
    }
    if cv.trail_snapshots_missing > 0 || cv.orphan_snapshots_on_disk > 0 {
        out.push(DiagnosticItem {
            code: "constant.vault_reconciliation_mismatch".to_string(),
            severity: "warn".to_string(),
            message: format!(
                "Vault mismatch: {} trail snapshot ref(s) missing on disk and {} unreferenced orphan snapshot(s) in `~/.constant/snapshots/`.",
                cv.trail_snapshots_missing, cv.orphan_snapshots_on_disk
            ),
        });
    }
    if cv.engrams_good_law_dangling > 0 {
        out.push(DiagnosticItem {
            code: "constant.dangling_engram_provenance".to_string(),
            severity: "warn".to_string(),
            message: format!(
                "{} of {} active `good_law` engram(s) lack verified snapshot provenance (all engrams: ephemeral_ch0={}, missing_chapter={}, missing_snapshot={}).",
                cv.engrams_good_law_dangling,
                cv.engrams_good_law,
                cv.engrams_dangling_ephemeral,
                cv.engrams_dangling_missing_chapter,
                cv.engrams_dangling_missing_snapshot,
            ),
        });
    }
    if cv.trail_absolute_snapshot_paths > 0 {
        out.push(DiagnosticItem {
            code: "constant.absolute_trail_paths".to_string(),
            severity: "info".to_string(),
            message: format!(
                "{} trail snapshot reference(s) use machine-specific absolute paths (Phase 1C adds portable vault-relative paths).",
                cv.trail_absolute_snapshot_paths
            ),
        });
    }

    // 7. Embedded secrets in native MCP/runtime configs
    if t2.total_secret_fields_detected > 0 {
        out.push(DiagnosticItem {
            code: "wiring.embedded_secrets".to_string(),
            severity: "warn".to_string(),
            message: format!(
                "{} secret-looking field(s) detected across native MCP/runtime configs (must be scrubbed to `${{CONSTANT_SECRET_*}}` placeholders on pack; zero values printed).",
                t2.total_secret_fields_detected
            ),
        });
    }

    // 8. Antigravity conversation_summaries.db raw FTS warning
    if excluded
        .unsafe_or_derived_dbs
        .iter()
        .any(|d| d.label.contains("conversation_summaries.db"))
    {
        out.push(DiagnosticItem {
            code: "privacy.agy_summaries_fts".to_string(),
            severity: "info".to_string(),
            message: "Antigravity `conversation_summaries.db` contains raw `conversations_fts` message bodies — excluded from packs so raw unredacted text never leaks.".to_string(),
        });
    }

    // 9. Codex dual v1/v2 memory stores
    if t1.codex_memories.v1.exists && t1.codex_memories.v2.exists {
        out.push(DiagnosticItem {
            code: "codex.dual_memory_stores".to_string(),
            severity: "info".to_string(),
            message: "Both `~/.codex/memories/` (v1) and `~/.codex/memories_v2/` (v2) are present; SQLite lease DBs stay local while markdown digests stay portable.".to_string(),
        });
    }

    out
}

// ---------------------------------------------------------------------------
// Workspace & Git Repo Anchor Resolution (Zero Subprocesses!)
// ---------------------------------------------------------------------------

fn scan_workspace_repos(
    root: &Path,
    home: &Path,
    approved_roots: &[PathBuf],
    cov: &mut ScanCoverage,
) -> (Vec<RepoLocalArtifactStat>, HashMap<String, Vec<RepoAnchor>>) {
    let mut repos = Vec::new();
    let mut slug_map: HashMap<String, Vec<RepoAnchor>> = HashMap::new();

    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let is_git = dir.join(".git").exists();
        let conventions = detect_convention_files(&dir);
        let local_prose = detect_local_prose(&dir);
        let settings_local = dir.join(".claude").join("settings.local.json");
        let (has_local, local_bytes) = regular_file_exists_and_size(&settings_local);

        if is_git || !conventions.is_empty() || !local_prose.is_empty() || has_local {
            let anchor = resolve_repo_anchor(&dir, home, approved_roots, cov);
            let slug = formats::claude::path_to_claude_slug(&dir);
            push_unique_anchor(&mut slug_map, slug, anchor.clone());
            if let Ok(canon) = fs::canonicalize(&dir) {
                push_unique_anchor(
                    &mut slug_map,
                    formats::claude::path_to_claude_slug(&canon),
                    anchor.clone(),
                );
            }
            if !conventions.is_empty() || !local_prose.is_empty() || has_local {
                repos.push(RepoLocalArtifactStat {
                    anchor,
                    git_ignore_status: "unverified".to_string(),
                    convention_files: conventions,
                    local_prose_files: local_prose,
                    has_settings_local: has_local,
                    settings_local_bytes: local_bytes,
                });
            }
        }

        // Stop descending inside a discovered git repository (nested submodules remain bounded).
        if is_git && depth > 0 {
            continue;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(err) => {
                cov.record_read_error(format!("read_dir {}: {err}", dir.display()));
                continue;
            }
        };
        let mut children: Vec<PathBuf> = Vec::new();
        for item in entries {
            let Ok(entry) = item else {
                cov.record_read_error(format!("dir entry under {}", dir.display()));
                continue;
            };
            let Ok(ft) = entry.file_type() else {
                cov.record_read_error(format!("file_type {}", entry.path().display()));
                continue;
            };
            if ft.is_symlink() {
                cov.skipped_links += 1;
                continue;
            }
            if !ft.is_dir() {
                continue;
            }
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            if name_s.starts_with('.') || SKIP_DIRS.contains(&name_s.as_ref()) {
                continue;
            }
            children.push(entry.path());
        }
        if !children.is_empty() && depth >= WORKSPACE_MAX_DEPTH {
            cov.depth_limited += 1;
            continue;
        }
        children.sort();
        for child in children.into_iter().rev() {
            stack.push((child, depth + 1));
        }
    }

    repos.sort_by(|a, b| a.anchor.key.cmp(&b.anchor.key));
    (repos, slug_map)
}

fn push_unique_anchor(
    map: &mut HashMap<String, Vec<RepoAnchor>>,
    slug: String,
    anchor: RepoAnchor,
) {
    let list = map.entry(slug).or_default();
    if !list
        .iter()
        .any(|existing| existing.key == anchor.key && existing.local_path == anchor.local_path)
    {
        list.push(anchor);
    }
}

fn detect_convention_files(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for rel in [
        "AGENTS.md",
        "CLAUDE.md",
        "GEMINI.md",
        ".claude/settings.json",
        ".mcp.json",
        ".constant/chip.json",
    ] {
        if regular_file_exists_and_size(&dir.join(rel)).0 {
            found.push(rel.to_string());
        }
    }
    found
}

fn detect_local_prose(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for rel in ["CLAUDE.local.md", "AGENTS.override.md"] {
        if regular_file_exists_and_size(&dir.join(rel)).0 {
            found.push(rel.to_string());
        }
    }
    found
}

/// Walk upward from `dir` (staying inside `approved_roots`) to locate the nearest
/// enclosing `.git` root so subdirectory CWDs anchor cleanly to their repo.
fn find_enclosing_git_root(dir: &Path, approved_roots: &[PathBuf]) -> Option<PathBuf> {
    let mut cur = Some(dir);
    let mut hops = 0usize;
    while let Some(p) = cur {
        if hops > 12 {
            break;
        }
        if p.join(".git").exists() {
            return Some(p.to_path_buf());
        }
        // Do not climb outside approved roots (e.g., stop at HOME or workspace root).
        if let Ok(canon) = fs::canonicalize(p)
            && approved_roots.iter().any(|r| r == &canon)
        {
            break;
        }
        cur = p.parent();
        hops += 1;
    }
    None
}

/// Resolve a machine-independent `RepoAnchor` directly from `.git/config` (supporting
/// linked git worktrees via `gitdir:` + `commondir`) with zero subprocesses.
pub fn resolve_repo_anchor(
    dir: &Path,
    home: &Path,
    approved_roots: &[PathBuf],
    cov: &mut ScanCoverage,
) -> RepoAnchor {
    let target_dir =
        find_enclosing_git_root(dir, approved_roots).unwrap_or_else(|| dir.to_path_buf());
    let display_name = sanitize_exported_label(
        target_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("repo"),
    );
    let safe_local_path = Some(alembic::redact_text(&target_dir.display().to_string()).0);

    if let Some(remote) = read_git_remote_url(&target_dir, approved_roots, cov) {
        let norm = normalize_git_remote_checked(&remote);
        if norm.redacted {
            return RepoAnchor {
                key: format!(
                    "git-redacted:{}",
                    sha256::hex(&norm.canonical)
                        .chars()
                        .take(12)
                        .collect::<String>()
                ),
                kind: RepoAnchorKind::GitRemoteAlias,
                display_name,
                local_path: safe_local_path,
                remote_url: None,
            };
        }
        if norm.is_alias {
            return RepoAnchor {
                key: format!("git-alias:{}", norm.canonical),
                kind: RepoAnchorKind::GitRemoteAlias,
                display_name,
                local_path: safe_local_path,
                remote_url: None,
            };
        }
        return RepoAnchor {
            key: format!("git:{}", norm.canonical),
            kind: RepoAnchorKind::GitRemote,
            display_name,
            local_path: safe_local_path,
            remote_url: Some(norm.canonical),
        };
    }

    if let Ok(rel) = target_dir.strip_prefix(home) {
        let safe_rel = alembic::redact_text(&rel.display().to_string()).0;
        return RepoAnchor {
            key: if safe_rel.is_empty() {
                "path:~".to_string()
            } else {
                format!("path:~/{safe_rel}")
            },
            kind: RepoAnchorKind::HomeRelative,
            display_name,
            local_path: safe_local_path,
            remote_url: None,
        };
    }

    let safe_ext = alembic::redact_text(&target_dir.display().to_string()).0;
    RepoAnchor {
        key: format!("ext-path:{safe_ext}"),
        kind: RepoAnchorKind::ExternalPath,
        display_name,
        local_path: safe_local_path,
        remote_url: None,
    }
}

fn read_git_remote_url(
    repo_dir: &Path,
    approved_roots: &[PathBuf],
    cov: &mut ScanCoverage,
) -> Option<String> {
    let dot_git = repo_dir.join(".git");
    let Ok(meta) = fs::symlink_metadata(&dot_git) else {
        return None;
    };
    let config_path = if meta.file_type().is_symlink() {
        cov.skipped_links += 1;
        return None;
    } else if meta.file_type().is_dir() {
        dot_git.join("config")
    } else if meta.file_type().is_file() {
        // Linked git worktree: `.git` contains `gitdir: <path>`
        let text = read_bounded_file(&dot_git, approved_roots, 64 * 1024, cov)?;
        let raw_gitdir = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("gitdir:"))?
            .trim();
        let gitdir = if Path::new(raw_gitdir).is_absolute() {
            PathBuf::from(raw_gitdir)
        } else {
            repo_dir.join(raw_gitdir)
        };
        if !path_within_approved(&gitdir, approved_roots) {
            cov.skipped_links += 1;
            return None;
        }
        let commondir_file = gitdir.join("commondir");
        if commondir_file.exists() {
            let common_raw = read_bounded_file(&commondir_file, approved_roots, 64 * 1024, cov)?;
            let common_s = common_raw.trim();
            let common = if Path::new(common_s).is_absolute() {
                PathBuf::from(common_s)
            } else {
                gitdir.join(common_s)
            };
            if !path_within_approved(&common, approved_roots) {
                cov.skipped_links += 1;
                return None;
            }
            common.join("config")
        } else {
            gitdir.join("config")
        }
    } else {
        return None;
    };

    let cfg = read_bounded_file(&config_path, approved_roots, MAX_GIT_CONFIG_BYTES, cov)?;
    parse_git_config_remote(&cfg)
}

fn parse_git_config_remote(cfg: &str) -> Option<String> {
    let mut current_remote: Option<String> = None;
    let mut origin_url: Option<String> = None;
    let mut first_url: Option<String> = None;

    for line in cfg.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let inner = &trimmed[1..trimmed.len() - 1];
            if let Some(rest) = inner.strip_prefix("remote ") {
                let name = rest.trim().trim_matches('"').to_string();
                current_remote = Some(name);
            } else {
                current_remote = None;
            }
            continue;
        }
        if let Some(ref rname) = current_remote
            && let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("url")
        {
            let url = v.trim().to_string();
            if !url.is_empty() {
                if rname == "origin" {
                    origin_url = Some(url.clone());
                }
                if first_url.is_none() {
                    first_url = Some(url);
                }
            }
        }
    }

    origin_url.or(first_url)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalizedGitRemote {
    pub canonical: String,
    pub is_alias: bool,
    pub redacted: bool,
}

/// Normalize HTTPS, SSH, and custom SSH-alias Git remotes safely:
/// - Strips `?query` and `#fragment` BEFORE any parsing so `?access_token=...` can never escape.
/// - Strips `user:pass@` userinfo.
/// - Lowercases ONLY the host; preserves non-default ports and provider-sensitive path case.
/// - Keeps dotless SSH host aliases explicit (`is_alias = true`) instead of collapsing them.
pub fn normalize_git_remote_checked(raw: &str) -> NormalizedGitRemote {
    let trimmed = raw.trim();
    // 1. Drop fragment and query FIRST so embedded query tokens never survive!
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let without_query = without_frag
        .split('?')
        .next()
        .unwrap_or(without_frag)
        .trim();

    let (scheme, remainder) = if let Some((sc, rest)) = without_query.split_once("://") {
        (Some(sc.to_ascii_lowercase()), rest)
    } else {
        (None, without_query)
    };

    let (host_port, raw_path) = if scheme.is_some() {
        // Strip optional `user[:pass]@` inside the authority segment only.
        let (authority, path_part) = match remainder.find('/') {
            Some(idx) => (&remainder[..idx], &remainder[idx + 1..]),
            None => (remainder, ""),
        };
        let host_part = match authority.rsplit_once('@') {
            Some((_, after_at)) => after_at,
            None => authority,
        };
        (host_part, path_part)
    } else {
        // SCP-like SSH syntax: `[user@]host:path`
        let after_user = match remainder.find('@') {
            Some(at) if remainder.find(':').is_some_and(|c| at < c) => &remainder[at + 1..],
            _ => remainder,
        };
        match after_user.split_once(':') {
            Some((h, p)) => (h, p),
            None => match after_user.split_once('/') {
                Some((h, p)) => (h, p),
                None => (after_user, ""),
            },
        }
    };

    // Parse host + optional port (preserving IPv6 bracket hosts and non-default ports).
    let (host_raw, port_opt) = if let Some(rest) = host_port.strip_prefix('[') {
        match rest.split_once(']') {
            Some((ipv6, tail)) => (
                format!("[{ipv6}]"),
                tail.strip_prefix(':').filter(|p| !p.is_empty()),
            ),
            None => (host_port.to_string(), None),
        }
    } else if let Some((h, p)) = host_port.rsplit_once(':')
        && !p.is_empty()
        && p.chars().all(|c| c.is_ascii_digit())
    {
        (h.to_string(), Some(p))
    } else {
        (host_port.to_string(), None)
    };

    let host = host_raw.to_ascii_lowercase();
    let keep_port = port_opt.filter(|port| {
        !matches!(
            (scheme.as_deref(), *port),
            (Some("https"), "443")
                | (Some("http"), "80")
                | (Some("ssh") | None, "22")
                | (Some("git"), "9418")
        )
    });

    let authority_norm = match keep_port {
        Some(p) => format!("{host}:{p}"),
        None => host.clone(),
    };

    let path_clean = raw_path.trim_matches('/');
    let path_no_git = path_clean
        .strip_suffix(".git")
        .or_else(|| path_clean.strip_suffix(".GIT"))
        .unwrap_or(path_clean)
        .trim_end_matches('/');

    let canonical = if path_no_git.is_empty() {
        authority_norm
    } else {
        format!("{authority_norm}/{path_no_git}")
    };

    let is_alias =
        !host.is_empty() && !host.contains('.') && host != "localhost" && !host.starts_with('[');

    let (redacted_str, hits) = alembic::redact_text(&canonical);
    let redacted = hits > 0 || canonical.contains('@');

    NormalizedGitRemote {
        canonical: if redacted { redacted_str } else { canonical },
        is_alias,
        redacted,
    }
}

/// Convenience helper returning the canonical normalized remote string.
pub fn normalize_git_remote(raw: &str) -> String {
    normalize_git_remote_checked(raw).canonical
}

// ---------------------------------------------------------------------------
// Tier 1 Scanners (Instructions, Claude Memories, Codex Memories, Constant)
// ---------------------------------------------------------------------------

fn inspect_instruction(
    runtime: &str,
    path: &Path,
    approved_roots: &[PathBuf],
    cov: &mut ScanCoverage,
) -> InstructionFileStat {
    if !path.exists() {
        return InstructionFileStat {
            runtime: runtime.to_string(),
            path: path.display().to_string(),
            exists: false,
            bytes: 0,
            lines: 0,
            sha256_prefix: None,
        };
    }
    let Some(text) = read_bounded_file(path, approved_roots, MAX_MD_READ_BYTES, cov) else {
        return InstructionFileStat {
            runtime: runtime.to_string(),
            path: path.display().to_string(),
            exists: true,
            bytes: 0,
            lines: 0,
            sha256_prefix: None,
        };
    };
    let bytes = text.len() as u64;
    let lines = text.lines().count();
    let digest = sha256::hex_bytes(text.as_bytes());
    InstructionFileStat {
        runtime: runtime.to_string(),
        path: path.display().to_string(),
        exists: true,
        bytes,
        lines,
        sha256_prefix: Some(digest.chars().take(12).collect()),
    }
}

fn scan_claude_memories(
    claude_root: &Path,
    home: &Path,
    slug_to_anchors: &HashMap<String, Vec<RepoAnchor>>,
    approved_roots: &[PathBuf],
    cov: &mut ScanCoverage,
) -> ClaudeMemorySummary {
    let projects_root = claude_root.join("projects");
    let mut dirs = Vec::new();
    let mut total_md_files = 0usize;
    let mut total_bytes = 0u64;
    let mut memory_index_count = 0usize;
    let mut over_startup_limit_count = 0usize;
    let mut git_anchored_dirs = 0usize;
    let mut git_alias_dirs = 0usize;
    let mut home_relative_dirs = 0usize;
    let mut external_path_dirs = 0usize;
    let mut orphaned_unbound_dirs = 0usize;
    let mut ambiguous_slug_dirs = 0usize;
    let mut dirs_without_sibling_jsonl = 0usize;
    let mut files_without_sibling_jsonl = 0usize;
    let mut type_counts: BTreeMap<String, usize> = BTreeMap::new();

    let entries = match fs::read_dir(&projects_root) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return ClaudeMemorySummary {
                project_dirs: 0,
                total_md_files: 0,
                total_bytes: 0,
                memory_index_count: 0,
                over_startup_limit_count: 0,
                git_anchored_dirs: 0,
                git_alias_dirs: 0,
                home_relative_dirs: 0,
                external_path_dirs: 0,
                orphaned_unbound_dirs: 0,
                ambiguous_slug_dirs: 0,
                dirs_without_sibling_jsonl: 0,
                files_without_sibling_jsonl: 0,
                type_counts,
                dirs,
            };
        }
        Err(err) => {
            cov.record_read_error(format!("read_dir {}: {err}", projects_root.display()));
            return ClaudeMemorySummary {
                project_dirs: 0,
                total_md_files: 0,
                total_bytes: 0,
                memory_index_count: 0,
                over_startup_limit_count: 0,
                git_anchored_dirs: 0,
                git_alias_dirs: 0,
                home_relative_dirs: 0,
                external_path_dirs: 0,
                orphaned_unbound_dirs: 0,
                ambiguous_slug_dirs: 0,
                dirs_without_sibling_jsonl: 0,
                files_without_sibling_jsonl: 0,
                type_counts,
                dirs,
            };
        }
    };

    for item in entries {
        let Ok(entry) = item else {
            cov.record_read_error(format!("dir entry under {}", projects_root.display()));
            continue;
        };
        let Ok(ft) = entry.file_type() else {
            cov.record_read_error(format!("file_type {}", entry.path().display()));
            continue;
        };
        if ft.is_symlink() {
            cov.skipped_links += 1;
            continue;
        }
        if !ft.is_dir() {
            continue;
        }
        let proj_dir = entry.path();
        let mem_dir = proj_dir.join("memory");
        match fs::symlink_metadata(&mem_dir) {
            Ok(m) if m.file_type().is_symlink() => {
                cov.skipped_links += 1;
                continue;
            }
            Ok(m) if m.file_type().is_dir() => {}
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                cov.record_read_error(format!("stat {}: {e}", mem_dir.display()));
                continue;
            }
        }
        let slug = entry.file_name().to_string_lossy().to_string();

        // Collect all `.md` files inside `memory/` (depth <= 3, no symlinks).
        let mut md_files = Vec::new();
        collect_md_files(&mem_dir, 0, &mut md_files, cov);
        if md_files.is_empty() {
            continue;
        }

        let mut dir_bytes = 0u64;
        let mut has_memory_index = false;
        let mut memory_index_lines = 0usize;
        let mut memory_index_bytes = 0u64;
        let mut dir_types: BTreeMap<String, usize> = BTreeMap::new();

        for md in &md_files {
            let sz = regular_file_size(md);
            dir_bytes += sz;
            let is_index = md.file_name().and_then(|n| n.to_str()) == Some("MEMORY.md")
                && md.parent() == Some(mem_dir.as_path());
            if is_index {
                has_memory_index = true;
                memory_index_bytes = sz;
                if let Some(text) = read_bounded_file(md, approved_roots, MAX_MD_READ_BYTES, cov) {
                    memory_index_lines = text.lines().count();
                }
            } else {
                let kind = read_frontmatter_type(md).unwrap_or_else(|| "untyped".to_string());
                *dir_types.entry(kind.clone()).or_insert(0) += 1;
                *type_counts.entry(kind).or_insert(0) += 1;
            }
        }

        let over_startup_limit = has_memory_index
            && (memory_index_lines > CLAUDE_MEMORY_LINE_LIMIT
                || memory_index_bytes > CLAUDE_MEMORY_BYTE_LIMIT);
        if has_memory_index {
            memory_index_count += 1;
        }
        if over_startup_limit {
            over_startup_limit_count += 1;
        }

        // Count sibling `.jsonl` transcripts and peek `cwd` (deterministic order, bounded read).
        let (sibling_jsonl_count, peeked_cwd) = peek_claude_project_cwd(&proj_dir, cov);
        if sibling_jsonl_count == 0 {
            dirs_without_sibling_jsonl += 1;
            files_without_sibling_jsonl += md_files.len();
        }

        // Resolve machine-independent anchor:
        // 1. Live verified directory `cwd` peeked from sibling `.jsonl`
        // 2. Unambiguous `path_to_claude_slug` match against scanned workspace repos
        //    (if multiple repos collide on one slug, quarantine as ambiguous!)
        // 3. Exact match against `$HOME` itself
        // 4. Quarantined `unbound:<slug>` (NEVER echoes untrusted non-existent `cwd` strings!)
        let anchor = if let Some(cwd) = peeked_cwd.as_deref().filter(|p| p.is_dir()) {
            resolve_repo_anchor(cwd, home, approved_roots, cov)
        } else if let Some(candidates) = slug_to_anchors.get(&slug) {
            if candidates.len() == 1 {
                candidates[0].clone()
            } else {
                ambiguous_slug_dirs += 1;
                RepoAnchor {
                    key: format!("unbound-ambiguous:{slug}"),
                    kind: RepoAnchorKind::Unbound,
                    display_name: sanitize_exported_label(&slug),
                    local_path: None,
                    remote_url: None,
                }
            }
        } else if formats::claude::path_to_claude_slug(home) == slug {
            RepoAnchor {
                key: "path:~".to_string(),
                kind: RepoAnchorKind::HomeRelative,
                display_name: "~".to_string(),
                local_path: Some(home.display().to_string()),
                remote_url: None,
            }
        } else {
            RepoAnchor {
                key: format!("unbound:{slug}"),
                kind: RepoAnchorKind::Unbound,
                display_name: sanitize_exported_label(&slug),
                local_path: None,
                remote_url: None,
            }
        };

        match anchor.kind {
            RepoAnchorKind::GitRemote => git_anchored_dirs += 1,
            RepoAnchorKind::GitRemoteAlias => git_alias_dirs += 1,
            RepoAnchorKind::HomeRelative => home_relative_dirs += 1,
            RepoAnchorKind::ExternalPath => external_path_dirs += 1,
            RepoAnchorKind::Unbound => orphaned_unbound_dirs += 1,
        }

        total_md_files += md_files.len();
        total_bytes += dir_bytes;

        dirs.push(ClaudeMemoryDirStat {
            slug,
            anchor,
            md_files: md_files.len(),
            bytes: dir_bytes,
            has_memory_index,
            memory_index_lines,
            memory_index_bytes,
            over_startup_limit,
            sibling_jsonl_count,
            types: dir_types,
        });
    }

    dirs.sort_by(|a, b| {
        b.md_files
            .cmp(&a.md_files)
            .then_with(|| a.slug.cmp(&b.slug))
    });

    ClaudeMemorySummary {
        project_dirs: dirs.len(),
        total_md_files,
        total_bytes,
        memory_index_count,
        over_startup_limit_count,
        git_anchored_dirs,
        git_alias_dirs,
        home_relative_dirs,
        external_path_dirs,
        orphaned_unbound_dirs,
        ambiguous_slug_dirs,
        dirs_without_sibling_jsonl,
        files_without_sibling_jsonl,
        type_counts,
        dirs,
    }
}

fn collect_md_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>, cov: &mut ScanCoverage) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(err) => {
            cov.record_read_error(format!("read_dir {}: {err}", dir.display()));
            return;
        }
    };
    for item in entries {
        let Ok(entry) = item else {
            cov.record_read_error(format!("dir entry under {}", dir.display()));
            continue;
        };
        let Ok(ft) = entry.file_type() else {
            cov.record_read_error(format!("file_type {}", entry.path().display()));
            continue;
        };
        if ft.is_symlink() {
            cov.skipped_links += 1;
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            if depth >= 3 {
                cov.depth_limited += 1;
            } else {
                collect_md_files(&path, depth + 1, out, cov);
            }
        } else if ft.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("md"))
        {
            out.push(path);
        }
    }
}

fn read_frontmatter_type(path: &Path) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let reader = BufReader::new(file.take(4096));
    let mut lines = reader.lines();
    let first = lines.next()?.ok()?;
    if first.trim() != "---" {
        return None;
    }
    for line in lines.take(24) {
        let Ok(l) = line else {
            break;
        };
        let t = l.trim();
        if t == "---" {
            break;
        }
        if let Some(rest) = t.strip_prefix("type:") {
            let val = rest.trim().trim_matches(|c| c == '"' || c == '\'');
            let norm = val.to_ascii_lowercase();
            if matches!(norm.as_str(), "user" | "feedback" | "project" | "reference") {
                return Some(norm);
            }
        }
    }
    None
}

fn peek_claude_project_cwd(proj_dir: &Path, cov: &mut ScanCoverage) -> (usize, Option<PathBuf>) {
    let entries = match fs::read_dir(proj_dir) {
        Ok(e) => e,
        Err(err) => {
            cov.record_read_error(format!("read_dir {}: {err}", proj_dir.display()));
            return (0, None);
        }
    };
    let mut jsonls = Vec::new();
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if name_s.ends_with(".jsonl") && !name_s.starts_with("agent-") {
            jsonls.push(entry.path());
        }
    }
    // Sort deterministically so sibling selection never depends on filesystem order.
    jsonls.sort();
    let count = jsonls.len();
    for path in jsonls.iter().take(5) {
        if let Ok(file) = fs::File::open(path) {
            let reader = BufReader::new(file.take(64 * 1024));
            for line in reader.lines().take(20).flatten() {
                if let Ok(v) = serde_json::from_str::<Value>(&line)
                    && let Some(cwd) = v.get("cwd").and_then(Value::as_str)
                    && !cwd.trim().is_empty()
                {
                    let candidate = PathBuf::from(cwd);
                    if candidate.is_dir() {
                        return (count, Some(candidate));
                    }
                }
            }
        }
    }
    (count, None)
}

fn scan_codex_memory_dir(
    dir: &Path,
    approved_roots: &[PathBuf],
    cov: &mut ScanCoverage,
) -> CodexMemoryStoreStat {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() => {
            cov.skipped_links += 1;
            return CodexMemoryStoreStat::absent(dir);
        }
        Ok(m) if m.file_type().is_dir() => {}
        Ok(_) => return CodexMemoryStoreStat::absent(dir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return CodexMemoryStoreStat::absent(dir);
        }
        Err(e) => {
            cov.record_read_error(format!("stat {}: {e}", dir.display()));
            return CodexMemoryStoreStat::absent(dir);
        }
    }

    let (memory_summary_lines, memory_summary_bytes) =
        file_lines_bytes(&dir.join("memory_summary.md"), approved_roots, cov);
    let (memory_md_lines, memory_md_bytes) =
        file_lines_bytes(&dir.join("MEMORY.md"), approved_roots, cov);
    let (_, raw_memories_bytes) =
        file_lines_bytes(&dir.join("raw_memories.md"), approved_roots, cov);
    let rollout_summaries_count = count_files_recursive(&dir.join("rollout_summaries"), 3, cov).0;
    let (_, total_bytes) = dir_size_excluding_git(dir, 4, cov);

    CodexMemoryStoreStat {
        path: dir.display().to_string(),
        exists: true,
        total_bytes,
        memory_summary_lines,
        memory_summary_bytes,
        memory_md_lines,
        memory_md_bytes,
        raw_memories_bytes,
        rollout_summaries_count,
    }
}

impl CodexMemoryStoreStat {
    fn absent(dir: &Path) -> Self {
        Self {
            path: dir.display().to_string(),
            exists: false,
            total_bytes: 0,
            memory_summary_lines: 0,
            memory_summary_bytes: 0,
            memory_md_lines: 0,
            memory_md_bytes: 0,
            raw_memories_bytes: 0,
            rollout_summaries_count: 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TrailRecordState {
    TrailOnly = 1,
    SnapshotMissing = 2,
    SnapshotPresent = 3,
}

fn scan_constant_vault(
    constant_root: &Path,
    approved_roots: &[PathBuf],
    cov: &mut ScanCoverage,
) -> ConstantVaultIntegrity {
    let snaps_root = constant_root.join("snapshots");
    let snaps_root_canon = fs::canonicalize(&snaps_root).ok();
    let mut disk_snapshots: BTreeSet<PathBuf> = BTreeSet::new();
    let mut snapshots_bytes = 0u64;
    let mut non_snapshot_files_in_vault = 0usize;

    match fs::symlink_metadata(&snaps_root) {
        Ok(m) if m.file_type().is_symlink() => {
            cov.skipped_links += 1;
        }
        Ok(m) if m.file_type().is_dir() => {
            let mut stack = vec![(snaps_root.clone(), 0usize)];
            while let Some((dir, depth)) = stack.pop() {
                let entries = match fs::read_dir(&dir) {
                    Ok(e) => e,
                    Err(e) => {
                        cov.record_read_error(format!("read_dir {}: {e}", dir.display()));
                        continue;
                    }
                };
                for item in entries {
                    let Ok(entry) = item else {
                        cov.record_read_error(format!("dir entry under {}", dir.display()));
                        continue;
                    };
                    let Ok(ft) = entry.file_type() else {
                        cov.record_read_error(format!("file_type {}", entry.path().display()));
                        continue;
                    };
                    if ft.is_symlink() {
                        cov.skipped_links += 1;
                        continue;
                    }
                    let p = entry.path();
                    if ft.is_dir() {
                        if depth < 3 {
                            stack.push((p, depth + 1));
                        } else {
                            cov.depth_limited += 1;
                        }
                        continue;
                    }
                    if !ft.is_file() {
                        non_snapshot_files_in_vault += 1;
                        continue;
                    }
                    let is_json = p
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
                    let name = entry.file_name();
                    let name_s = name.to_string_lossy();
                    if is_json && !name_s.starts_with('.') {
                        let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
                        snapshots_bytes += sz;
                        if let Ok(canon) = fs::canonicalize(&p) {
                            disk_snapshots.insert(canon);
                        }
                    } else {
                        non_snapshot_files_in_vault += 1;
                    }
                }
            }
        }
        Ok(_) => non_snapshot_files_in_vault += 1,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => cov.record_read_error(format!("stat {}: {e}", snaps_root.display())),
    }

    let mut trail_rows = 0usize;
    let mut trail_parse_errors = 0usize;
    let mut distinct_snap_strings: BTreeSet<String> = BTreeSet::new();
    let mut referenced_present_canon: BTreeSet<PathBuf> = BTreeSet::new();
    let mut referenced_missing_strings: BTreeSet<String> = BTreeSet::new();
    let mut abs_paths = 0usize;
    let mut rel_paths = 0usize;
    // Map `(handle, chapter)` -> `bool` (true if its referenced snapshot exists on disk inside vault).
    let mut chapter_snapshot_present: HashMap<(String, u32), bool> = HashMap::new();
    // Map `(runtime_label, session_id)` -> strongest trail state seen.
    let mut session_trail_state: HashMap<(String, String), TrailRecordState> = HashMap::new();

    let trail_path = constant_root.join("trail.jsonl");
    if trail_path.exists()
        && let Some(text) =
            read_bounded_file(&trail_path, approved_roots, MAX_LEDGER_READ_BYTES, cov)
    {
        for (idx, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            trail_rows += 1;
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                trail_parse_errors += 1;
                cov.record_parse_error(format!("trail.jsonl line {}: invalid JSON", idx + 1));
                continue;
            };

            let snap_raw = v
                .get("snapshot")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let row_state = if let Some(snap_s) = snap_raw {
                if distinct_snap_strings.insert(snap_s.to_string()) {
                    if Path::new(snap_s).is_absolute() {
                        abs_paths += 1;
                    } else {
                        rel_paths += 1;
                    }
                }
                let resolved =
                    resolve_contained_snapshot(&snaps_root, snaps_root_canon.as_deref(), snap_s);
                let present = resolved
                    .as_ref()
                    .is_some_and(|c| disk_snapshots.contains(c) && regular_file_size(c) > 0);
                if let Some(c) = resolved.filter(|_| present) {
                    referenced_present_canon.insert(c);
                } else {
                    referenced_missing_strings.insert(snap_s.to_string());
                }
                if let (Some(h), Some(n)) = (
                    v.get("handle").and_then(Value::as_str),
                    v.get("n").and_then(Value::as_u64),
                ) {
                    let entry = chapter_snapshot_present
                        .entry((h.to_string(), n as u32))
                        .or_insert(false);
                    *entry = *entry || present;
                }
                if present {
                    TrailRecordState::SnapshotPresent
                } else {
                    TrailRecordState::SnapshotMissing
                }
            } else {
                TrailRecordState::TrailOnly
            };

            // Attribute row state to the exact `(runtime, session_id)` keys this row covers.
            let from_rt = v.get("from").and_then(Value::as_str).unwrap_or("");
            let to_rt = v.get("to").and_then(Value::as_str).unwrap_or("");
            let id_field = v.get("id").and_then(Value::as_str).unwrap_or("");
            let conv_field = v.get("conversation").and_then(Value::as_str).unwrap_or("");
            let source_id_field = v.get("source_id").and_then(Value::as_str).unwrap_or("");

            if is_native_runtime_label(from_rt) {
                for sid in [source_id_field, conv_field] {
                    if !sid.is_empty() {
                        bump_state(&mut session_trail_state, from_rt, sid, row_state);
                    }
                }
                if to_rt == "record" && !id_field.is_empty() {
                    bump_state(&mut session_trail_state, from_rt, id_field, row_state);
                }
            }
            if is_native_runtime_label(to_rt) && !id_field.is_empty() {
                bump_state(&mut session_trail_state, to_rt, id_field, row_state);
            }
            // Fallback for rows that lack `from`/`to` (e.g. minimal fixtures): record under wildcard `*`.
            if !is_native_runtime_label(from_rt) && !is_native_runtime_label(to_rt) {
                for sid in [source_id_field, conv_field, id_field] {
                    if !sid.is_empty() {
                        bump_state(&mut session_trail_state, "*", sid, row_state);
                    }
                }
            }
        }
    }

    let orphan_snapshots_on_disk = disk_snapshots
        .iter()
        .filter(|p| !referenced_present_canon.contains(*p))
        .count();

    // Engrams provenance reconciliation (separating ephemeral ch0 vs missing chapter vs missing snapshot)
    let mut engrams_total = 0usize;
    let mut engrams_parse_errors = 0usize;
    let mut engrams_good_law = 0usize;
    let mut engrams_dangling_ephemeral = 0usize;
    let mut engrams_dangling_missing_chapter = 0usize;
    let mut engrams_dangling_missing_snapshot = 0usize;
    let mut engrams_good_law_dangling = 0usize;

    let engrams_path = constant_root.join("engrams.jsonl");
    if engrams_path.exists()
        && let Some(text) =
            read_bounded_file(&engrams_path, approved_roots, MAX_LEDGER_READ_BYTES, cov)
    {
        for (idx, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                engrams_parse_errors += 1;
                cov.record_parse_error(format!("engrams.jsonl line {}: invalid JSON", idx + 1));
                continue;
            };
            engrams_total += 1;
            let is_good = v.get("status").and_then(Value::as_str) == Some("good_law");
            if is_good {
                engrams_good_law += 1;
            }
            let prov = v.get("provenance").and_then(Value::as_object);
            let h = prov
                .and_then(|p| p.get("handle"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let ch = prov
                .and_then(|p| p.get("chapter"))
                .and_then(Value::as_u64)
                .unwrap_or(0) as u32;

            let dangling = if ch == 0 || h.is_empty() || h.starts_with("live-") {
                engrams_dangling_ephemeral += 1;
                true
            } else {
                match chapter_snapshot_present.get(&(h.to_string(), ch)) {
                    Some(true) => false,
                    Some(false) => {
                        engrams_dangling_missing_snapshot += 1;
                        true
                    }
                    None => {
                        engrams_dangling_missing_chapter += 1;
                        true
                    }
                }
            };
            if dangling && is_good {
                engrams_good_law_dangling += 1;
            }
        }
    }

    // Native session coverage via Constant's shared offline discovery engine (ALL 5 runtimes!)
    let native_sessions_detected = collect_native_session_coverage(&session_trail_state, cov);

    ConstantVaultIntegrity {
        snapshots_on_disk: disk_snapshots.len(),
        snapshots_bytes,
        non_snapshot_files_in_vault,
        trail_rows,
        trail_parse_errors,
        trail_distinct_snapshots: distinct_snap_strings.len(),
        trail_snapshots_present: referenced_present_canon.len(),
        trail_snapshots_missing: referenced_missing_strings.len(),
        orphan_snapshots_on_disk,
        trail_absolute_snapshot_paths: abs_paths,
        trail_relative_snapshot_paths: rel_paths,
        engrams_total,
        engrams_parse_errors,
        engrams_good_law,
        engrams_dangling_ephemeral,
        engrams_dangling_missing_chapter,
        engrams_dangling_missing_snapshot,
        engrams_good_law_dangling,
        policy_exists: regular_file_exists_and_size(&constant_root.join("policy.json")).0,
        native_sessions_detected,
    }
}

fn is_native_runtime_label(s: &str) -> bool {
    matches!(
        s,
        "claude" | "codex" | "antigravity" | "opencode" | "gemini"
    )
}

fn bump_state(
    map: &mut HashMap<(String, String), TrailRecordState>,
    runtime: &str,
    id: &str,
    state: TrailRecordState,
) {
    let key = (runtime.to_string(), id.to_string());
    map.entry(key)
        .and_modify(|existing| {
            if state > *existing {
                *existing = state;
            }
        })
        .or_insert(state);
}

fn resolve_contained_snapshot(
    snaps_root: &Path,
    snaps_root_canon: Option<&Path>,
    raw: &str,
) -> Option<PathBuf> {
    let root_canon = snaps_root_canon?;
    let p = Path::new(raw);
    let candidate = if p.is_absolute() {
        p.to_path_buf()
    } else if let Some(rest) = raw.strip_prefix("snapshots/") {
        snaps_root.join(rest)
    } else {
        snaps_root.join(p)
    };
    let canon = fs::canonicalize(&candidate).ok()?;
    canon.starts_with(root_canon).then_some(canon)
}

fn collect_native_session_coverage(
    session_trail_state: &HashMap<(String, String), TrailRecordState>,
    cov: &mut ScanCoverage,
) -> NativeSessionCoverage {
    let runtimes = [
        Runtime::Claude,
        Runtime::Codex,
        Runtime::Antigravity,
        Runtime::OpenCode,
        Runtime::Gemini,
    ];
    let mut per_runtime = Vec::with_capacity(runtimes.len());
    let mut totals = SessionSealStates::default();
    let mut total_physical_files = 0usize;
    let mut total_unique_ids = 0usize;
    let mut total_duplicate_id_files = 0usize;

    for rt in runtimes {
        let label = rt.label();
        let (sessions, inv) = alembic::offline_native_inventory(rt, true);
        let inv_errors = inv.walk_errors + inv.unreadable_headers + inv.unsupported;
        cov.native_inventory_errors += inv_errors;

        let physical_files = sessions.len();
        let mut unique: BTreeSet<String> = BTreeSet::new();
        let mut unknown_empty_ids = 0usize;
        for s in &sessions {
            if s.id.trim().is_empty() {
                unknown_empty_ids += 1;
            } else {
                unique.insert(s.id.clone());
            }
        }
        let unique_ids = unique.len();
        let duplicate_id_files = physical_files
            .saturating_sub(unknown_empty_ids)
            .saturating_sub(unique_ids);

        let mut states = SessionSealStates {
            unknown: unknown_empty_ids + inv.unreadable_headers + inv.unsupported,
            ..SessionSealStates::default()
        };

        for id in &unique {
            let st = session_trail_state
                .get(&(label.to_string(), id.clone()))
                .copied()
                .or_else(|| {
                    session_trail_state
                        .get(&("*".to_string(), id.clone()))
                        .copied()
                });
            match st {
                Some(TrailRecordState::SnapshotPresent) => states.snapshot_present_unverified += 1,
                Some(TrailRecordState::SnapshotMissing) => states.snapshot_missing += 1,
                Some(TrailRecordState::TrailOnly) => states.trail_only += 1,
                None => states.unseen += 1,
            }
        }

        let status = if inv_errors > 0 {
            if physical_files == 0 {
                "unavailable"
            } else {
                "partial"
            }
        } else if physical_files == 0 {
            "absent"
        } else {
            "ok"
        };

        total_physical_files += physical_files;
        total_unique_ids += unique_ids;
        total_duplicate_id_files += duplicate_id_files;
        totals.add_assign(&states);

        per_runtime.push(PerRuntimeCoverage {
            runtime: label.to_string(),
            status: status.to_string(),
            physical_files,
            unique_ids,
            duplicate_id_files,
            archived_files: inv.archived,
            inventory_errors: inv_errors,
            states,
        });
    }

    NativeSessionCoverage {
        total_physical_files,
        total_unique_ids,
        total_duplicate_id_files,
        states: totals,
        per_runtime,
    }
}

// ---------------------------------------------------------------------------
// Tier 2 Wiring Scanners (MCPs, Configs, Secret Counting — ZERO Secret Values!)
// ---------------------------------------------------------------------------

fn inspect_json_config(
    runtime: &str,
    label: &str,
    path: &Path,
    mcp_key: Option<&str>,
    include_claude_project_mcps: bool,
    approved_roots: &[PathBuf],
    cov: &mut ScanCoverage,
) -> ConfigInspectStat {
    if !path.exists() {
        return ConfigInspectStat {
            runtime: runtime.to_string(),
            label: label.to_string(),
            path: path.display().to_string(),
            exists: false,
            status: "absent".to_string(),
            bytes: 0,
            mcp_server_count: 0,
            mcp_servers: Vec::new(),
            secret_fields_detected: 0,
        };
    }
    let Some(raw) = read_bounded_file(path, approved_roots, MAX_CONFIG_READ_BYTES, cov) else {
        return ConfigInspectStat {
            runtime: runtime.to_string(),
            label: label.to_string(),
            path: path.display().to_string(),
            exists: true,
            status: "unreadable".to_string(),
            bytes: 0,
            mcp_server_count: 0,
            mcp_servers: Vec::new(),
            secret_fields_detected: 0,
        };
    };
    let bytes = raw.len() as u64;
    let parsed = serde_json::from_str::<Value>(&raw);

    let mut mcp_set: BTreeSet<String> = BTreeSet::new();
    let (status, secret_fields_detected) = match parsed {
        Ok(ref val) => {
            if let Some(mk) = mcp_key {
                if let Some(obj) = val.get(mk).and_then(Value::as_object) {
                    for k in obj.keys() {
                        mcp_set.insert(sanitize_exported_label(k));
                    }
                }
                if include_claude_project_mcps
                    && let Some(projects) = val.get("projects").and_then(Value::as_object)
                {
                    for proj in projects.values() {
                        if let Some(pmcp) = proj.get(mk).and_then(Value::as_object) {
                            for k in pmcp.keys() {
                                mcp_set.insert(sanitize_exported_label(k));
                            }
                        }
                    }
                }
            }
            ("ok".to_string(), count_secrets_in_json(val))
        }
        Err(err) => {
            cov.record_parse_error(format!("invalid JSON {}: {err}", path.display()));
            ("malformed".to_string(), alembic::redact_text(&raw).1)
        }
    };

    let mcp_servers: Vec<String> = mcp_set.into_iter().collect();
    ConfigInspectStat {
        runtime: runtime.to_string(),
        label: label.to_string(),
        path: path.display().to_string(),
        exists: true,
        status,
        bytes,
        mcp_server_count: mcp_servers.len(),
        mcp_servers,
        secret_fields_detected,
    }
}

fn sanitize_exported_label(raw: &str) -> String {
    let safe = crate::term_safe(raw.trim());
    let (_, hits) = alembic::redact_text(&safe);
    if hits > 0
        || safe.contains("://")
        || safe.contains('?')
        || safe.contains('=')
        || safe.len() > 80
    {
        "[redacted-name]".to_string()
    } else {
        safe
    }
}

fn count_secrets_in_json(value: &Value) -> usize {
    match value {
        Value::String(s) => usize::from(alembic::redact_text(s).1 > 0),
        Value::Array(items) => items.iter().map(count_secrets_in_json).sum(),
        Value::Object(map) => {
            let mut count = 0usize;
            for (k, v) in map {
                if alembic::is_secret_json_key(k)
                    && let Value::String(s) = v
                {
                    let t = s.trim();
                    if !t.is_empty() && !t.starts_with("${") && !t.starts_with("[redacted") {
                        count += 1;
                        continue;
                    }
                }
                count += count_secrets_in_json(v);
            }
            count
        }
        _ => 0,
    }
}

fn inspect_codex_toml_config(
    path: &Path,
    approved_roots: &[PathBuf],
    cov: &mut ScanCoverage,
) -> ConfigInspectStat {
    if !path.exists() {
        return ConfigInspectStat {
            runtime: "codex".to_string(),
            label: "~/.codex/config.toml".to_string(),
            path: path.display().to_string(),
            exists: false,
            status: "absent".to_string(),
            bytes: 0,
            mcp_server_count: 0,
            mcp_servers: Vec::new(),
            secret_fields_detected: 0,
        };
    }
    let Some(raw) = read_bounded_file(path, approved_roots, MAX_CONFIG_READ_BYTES, cov) else {
        return ConfigInspectStat {
            runtime: "codex".to_string(),
            label: "~/.codex/config.toml".to_string(),
            path: path.display().to_string(),
            exists: true,
            status: "unreadable".to_string(),
            bytes: 0,
            mcp_server_count: 0,
            mcp_servers: Vec::new(),
            secret_fields_detected: 0,
        };
    };
    let bytes = raw.len() as u64;
    let mut servers = BTreeSet::new();
    let mut secret_count = 0usize;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[')
            && let Some(end) = trimmed.find(']')
        {
            let hdr = trimmed[1..end].trim();
            if let Some(rest) = hdr.strip_prefix("mcp_servers.") {
                let name = rest
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('"');
                if !name.is_empty() {
                    servers.insert(sanitize_exported_label(name));
                }
            }
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().trim_matches('"').trim_matches('\'');
            // Strip only unquoted `#` comments so secrets containing `#` stay intact for inspection.
            let val = strip_unquoted_toml_comment(v).trim();
            let unquoted = val.trim_matches('"').trim_matches('\'').trim();
            if unquoted.is_empty() || unquoted.starts_with("${") {
                continue;
            }
            if alembic::is_secret_json_key(key) || alembic::redact_text(unquoted).1 > 0 {
                secret_count += 1;
            }
        }
    }

    let mcp_servers: Vec<String> = servers.into_iter().collect();
    ConfigInspectStat {
        runtime: "codex".to_string(),
        label: "~/.codex/config.toml".to_string(),
        path: path.display().to_string(),
        exists: true,
        status: "ok".to_string(),
        bytes,
        mcp_server_count: mcp_servers.len(),
        mcp_servers,
        secret_fields_detected: secret_count,
    }
}

fn strip_unquoted_toml_comment(s: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '#' && !in_single && !in_double {
            return &s[..idx];
        }
    }
    s
}

fn claude_desktop_config_path(home: &Path) -> PathBuf {
    if cfg!(target_os = "macos") {
        home.join("Library")
            .join("Application Support")
            .join("Claude")
            .join("claude_desktop_config.json")
    } else {
        home.join(".config")
            .join("Claude")
            .join("claude_desktop_config.json")
    }
}

fn scan_skills_hub(
    agents_root: &Path,
    claude_root: &Path,
    codex_root: &Path,
    gemini_root: &Path,
    opencode_cfg: &Path,
    cov: &mut ScanCoverage,
) -> SkillsHubStat {
    let skills_dir = agents_root.join("skills");
    let skill_count = fs::read_dir(&skills_dir)
        .ok()
        .map(|it| {
            it.flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir() || t.is_symlink()))
                .count()
        })
        .unwrap_or(0);

    // Measure ONLY allowlisted portable entries under `~/.agents/`.
    let mut allowlisted_bytes = 0u64;
    for sub in AGENTS_ALLOWLIST_DIRS {
        allowlisted_bytes += dir_size_excluding_git(&agents_root.join(sub), 5, cov).1;
    }
    for file in AGENTS_ALLOWLIST_FILES {
        allowlisted_bytes += regular_file_size(&agents_root.join(file));
    }
    let has_skill_lock = regular_file_exists_and_size(&agents_root.join(".skill-lock.json")).0;

    let runtime_links = vec![
        inspect_skill_link("claude", &claude_root.join("skills")),
        inspect_skill_link("codex", &codex_root.join("skills")),
        inspect_skill_link("antigravity", &gemini_root.join("skills")),
        inspect_skill_link("opencode", &opencode_cfg.join("skills")),
    ];

    SkillsHubStat {
        root: agents_root.display().to_string(),
        exists: agents_root.is_dir(),
        skill_count,
        allowlisted_bytes,
        has_skill_lock,
        runtime_links,
    }
}

fn inspect_skill_link(runtime: &str, path: &Path) -> SkillSymlinkStat {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return SkillSymlinkStat {
            runtime: runtime.to_string(),
            path: path.display().to_string(),
            exists: false,
            is_symlink: false,
            target: None,
            symlink_entries: 0,
            broken_entries: 0,
            broken: false,
        };
    };
    let is_symlink = meta.file_type().is_symlink();
    let target = if is_symlink {
        fs::read_link(path).ok().map(|p| p.display().to_string())
    } else {
        None
    };
    let mut symlink_entries = 0usize;
    let mut broken_entries = 0usize;
    if !is_symlink
        && path.is_dir()
        && let Ok(entries) = fs::read_dir(path)
    {
        for e in entries.flatten() {
            let p = e.path();
            if fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink()) {
                symlink_entries += 1;
                if !p.exists() {
                    broken_entries += 1;
                }
            }
        }
    }
    let broken = (is_symlink && !path.exists()) || broken_entries > 0;
    SkillSymlinkStat {
        runtime: runtime.to_string(),
        path: path.display().to_string(),
        exists: true,
        is_symlink,
        target,
        symlink_entries,
        broken_entries,
        broken,
    }
}

// ---------------------------------------------------------------------------
// Excluded / Safety Boundaries & Workstation Extras
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn scan_excluded(
    home: &Path,
    claude_root: &Path,
    codex_root: &Path,
    gemini_root: &Path,
    agy_root: &Path,
    opencode_data: &Path,
    constant_root: &Path,
    cov: &mut ScanCoverage,
) -> ExcludedSummary {
    let mut reprintable = Vec::new();
    let claude_jsonl_bytes = sum_matching_files(&claude_root.join("projects"), 3, cov, |p| {
        p.extension().and_then(|e| e.to_str()) == Some("jsonl")
    }) + regular_file_size(&claude_root.join("history.jsonl"));
    if claude_jsonl_bytes > 0 {
        reprintable.push(ExcludedItem {
            label: "Claude raw transcripts".to_string(),
            path: claude_root.join("projects").display().to_string(),
            bytes: claude_jsonl_bytes,
            reason: "reprint on demand from Constant Dry Masters".to_string(),
        });
    }
    let codex_raw_bytes = count_files_recursive(&codex_root.join("sessions"), 5, cov).1
        + count_files_recursive(&codex_root.join("archived_sessions"), 5, cov).1
        + regular_file_size(&codex_root.join("thread_history_1.sqlite"))
        + regular_file_size(&codex_root.join("state_5.sqlite"))
        + regular_file_size(&codex_root.join("history.jsonl"));
    if codex_raw_bytes > 0 {
        reprintable.push(ExcludedItem {
            label: "Codex raw sessions & thread DBs".to_string(),
            path: codex_root.join("sessions").display().to_string(),
            bytes: codex_raw_bytes,
            reason: "reprint on demand from Constant Dry Masters".to_string(),
        });
    }
    let agy_raw_bytes = count_files_recursive(&agy_root.join("brain"), 5, cov).1
        + count_files_recursive(&agy_root.join("conversations"), 3, cov).1;
    if agy_raw_bytes > 0 {
        reprintable.push(ExcludedItem {
            label: "Antigravity raw brain & conversations".to_string(),
            path: agy_root.join("brain").display().to_string(),
            bytes: agy_raw_bytes,
            reason: "reprint on demand from Constant Dry Masters".to_string(),
        });
    }
    let oc_raw_bytes = count_files_recursive(opencode_data, 4, cov).1;
    if oc_raw_bytes > 0 {
        reprintable.push(ExcludedItem {
            label: "OpenCode session store".to_string(),
            path: opencode_data.display().to_string(),
            bytes: oc_raw_bytes,
            reason: "reprint via `opencode session import`".to_string(),
        });
    }
    // Legacy Gemini CLI `tmp/*/chats/` is a supported read-only source — NEVER classify as disposable cache!
    let gemini_chats_bytes = sum_matching_files(&gemini_root.join("tmp"), 5, cov, |p| {
        formats::under_chats(p)
            && matches!(
                p.extension().and_then(|e| e.to_str()),
                Some("json") | Some("jsonl")
            )
    });
    if gemini_chats_bytes > 0 {
        reprintable.push(ExcludedItem {
            label: "Legacy Gemini chats (read-only src)".to_string(),
            path: gemini_root.join("tmp").display().to_string(),
            bytes: gemini_chats_bytes,
            reason: "read-only legacy source — seal into Constant Dry Masters".to_string(),
        });
    }

    let mut reauth = Vec::new();
    for (label, path, reason) in [
        (
            "Codex auth.json",
            codex_root.join("auth.json"),
            "machine-local OAuth — re-run `codex login`",
        ),
        (
            "Remote MCP OAuth cache",
            home.join(".mcp-auth"),
            "machine-local OAuth tokens — re-authenticate on target",
        ),
        (
            "Gemini google_accounts.json",
            gemini_root.join("google_accounts.json"),
            "machine-local OAuth — re-login on target",
        ),
        (
            "SSH keys (~/.ssh)",
            home.join(".ssh"),
            "never bundled — manage keys directly per host",
        ),
    ] {
        let bytes = path_size(&path, 2, cov);
        if bytes > 0 {
            reauth.push(ExcludedItem {
                label: label.to_string(),
                path: path.display().to_string(),
                bytes,
                reason: reason.to_string(),
            });
        }
    }

    let mut unsafe_dbs = Vec::new();
    for (label, path, reason) in [
        (
            "Antigravity conversation_summaries.db",
            agy_root.join("conversation_summaries.db"),
            "contains `conversations_fts` raw message bodies — never pack raw",
        ),
        (
            "Codex memories_1.sqlite",
            codex_root.join("memories_1.sqlite"),
            "holds machine-local worker leases & consolidation watermarks",
        ),
        (
            "Codex memories_v2_1.sqlite",
            codex_root.join("memories_v2_1.sqlite"),
            "holds machine-local v2 job leases & watermarks",
        ),
        (
            "Constant index.sqlite",
            constant_root.join("index.sqlite"),
            "derived FTS5 view — rebuilt automatically from snapshots",
        ),
    ] {
        let bytes = regular_file_size(&path);
        if bytes > 0 {
            unsafe_dbs.push(ExcludedItem {
                label: label.to_string(),
                path: path.display().to_string(),
                bytes,
                reason: reason.to_string(),
            });
        }
    }

    let mut caches = Vec::new();
    let claude_cache_bytes: u64 = [
        "plugins",
        "file-history",
        "telemetry",
        "cache",
        "debug",
        "jobs",
    ]
    .iter()
    .map(|d| count_files_recursive(&claude_root.join(d), 4, cov).1)
    .sum();
    if claude_cache_bytes > 0 {
        caches.push(ExcludedItem {
            label: "Claude disposable caches & plugins".to_string(),
            path: claude_root.display().to_string(),
            bytes: claude_cache_bytes,
            reason: "reinstallable / disposable".to_string(),
        });
    }
    let codex_cache_bytes: u64 = [
        ".tmp",
        "tmp",
        "generated_images",
        "packages",
        "computer-use",
        "cache",
        "plugins",
        "logs_2.sqlite",
    ]
    .iter()
    .map(|d| path_size(&codex_root.join(d), 4, cov))
    .sum();
    if codex_cache_bytes > 0 {
        caches.push(ExcludedItem {
            label: "Codex disposable caches & temp".to_string(),
            path: codex_root.display().to_string(),
            bytes: codex_cache_bytes,
            reason: "reinstallable / disposable".to_string(),
        });
    }
    let gemini_non_chat_tmp = sum_matching_files(&gemini_root.join("tmp"), 5, cov, |p| {
        !formats::under_chats(p)
    });
    let gemini_cache_bytes =
        gemini_non_chat_tmp + count_files_recursive(&gemini_root.join("config/plugins"), 4, cov).1;
    if gemini_cache_bytes > 0 {
        caches.push(ExcludedItem {
            label: "Gemini/Agy caches & plugins".to_string(),
            path: gemini_root.display().to_string(),
            bytes: gemini_cache_bytes,
            reason: "reinstallable / disposable".to_string(),
        });
    }

    let mut zero_byte_harness_stubs = Vec::new();
    for stub in ZERO_BYTE_STUBS {
        let p = home.join(stub);
        if p.exists() && path_size(&p, 2, cov) == 0 {
            zero_byte_harness_stubs.push(format!("~/{stub}"));
        }
    }

    ExcludedSummary {
        reprintable_raw_transcripts: reprintable,
        reauth_credentials: reauth,
        unsafe_or_derived_dbs: unsafe_dbs,
        disposable_caches: caches,
        zero_byte_harness_stubs,
    }
}

fn scan_workstation_extras(home: &Path, cov: &mut ScanCoverage) -> WorkstationExtras {
    let mut multiplexers = Vec::new();
    for (label, path) in [
        ("herdr config", home.join(".config").join("herdr")),
        ("herdr-app config", home.join(".config").join("herdr-app")),
        ("herdr-web share", home.join(".local/share/herdr-web")),
        ("tmux config", home.join(".tmux.conf")),
    ] {
        if path.exists() {
            multiplexers.push(inspect_dir_bucket(label, &path, cov));
        }
    }

    let mut scheduled_daemons = Vec::new();
    let daemon_dir = if cfg!(target_os = "macos") {
        home.join("Library").join("LaunchAgents")
    } else {
        home.join(".config").join("systemd").join("user")
    };
    if let Ok(entries) = fs::read_dir(&daemon_dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let low = name.to_ascii_lowercase();
            let is_unit =
                low.ends_with(".plist") || low.ends_with(".service") || low.ends_with(".timer");
            if is_unit && DAEMON_KEYWORDS.iter().any(|k| low.contains(k)) {
                scheduled_daemons.push(crate::term_safe(&name));
            }
        }
    }
    scheduled_daemons.sort();

    let mut shell_and_git_files = Vec::new();
    for name in [".zshrc", ".zshenv", ".bashrc", ".gitconfig"] {
        if home.join(name).is_file() {
            shell_and_git_files.push(format!("~/{name}"));
        }
    }
    if let Ok(entries) = fs::read_dir(home) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with(".gitconfig-") && e.file_type().is_ok_and(|t| t.is_file()) {
                shell_and_git_files.push(format!("~/{}", crate::term_safe(&name)));
            }
        }
    }
    shell_and_git_files.sort();

    WorkstationExtras {
        multiplexers,
        scheduled_daemons,
        shell_and_git_files,
    }
}

// ---------------------------------------------------------------------------
// Bounded Safe Filesystem Helpers
// ---------------------------------------------------------------------------

fn path_within_approved(path: &Path, approved_roots: &[PathBuf]) -> bool {
    let Ok(canon) = fs::canonicalize(path) else {
        return false;
    };
    approved_roots.iter().any(|root| canon.starts_with(root))
}

/// Read a bounded regular file while preventing symlink escape outside `approved_roots`,
/// special-file stalls (FIFOs/devices), and unbounded memory reads.
fn read_bounded_file(
    path: &Path,
    approved_roots: &[PathBuf],
    max_bytes: u64,
    cov: &mut ScanCoverage,
) -> Option<String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            cov.record_read_error(format!("stat {}: {e}", path.display()));
            return None;
        }
    };
    if meta.file_type().is_symlink() {
        if !path_within_approved(path, approved_roots) {
            cov.skipped_links += 1;
            return None;
        }
        let target_meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(_) => {
                cov.skipped_links += 1;
                return None;
            }
        };
        if !target_meta.is_file() {
            cov.skipped_links += 1;
            return None;
        }
    } else if !meta.file_type().is_file() {
        return None;
    }

    let file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            cov.record_read_error(format!("open {}: {e}", path.display()));
            return None;
        }
    };
    let mut buf = Vec::new();
    if let Err(e) = file.take(max_bytes + 1).read_to_end(&mut buf) {
        cov.record_read_error(format!("read {}: {e}", path.display()));
        return None;
    }
    if buf.len() as u64 > max_bytes {
        cov.record_read_error(format!(
            "file exceeds {max_bytes}-byte read cap: {}",
            path.display()
        ));
        return None;
    }
    match String::from_utf8(buf) {
        Ok(s) => Some(s),
        Err(_) => {
            cov.record_parse_error(format!("non-UTF-8 text file: {}", path.display()));
            None
        }
    }
}

fn inspect_dir_bucket(label: &str, path: &Path, cov: &mut ScanCoverage) -> DirBucketStat {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => {
            cov.skipped_links += 1;
            return DirBucketStat {
                label: label.to_string(),
                path: path.display().to_string(),
                exists: false,
                files: 0,
                bytes: 0,
            };
        }
        Ok(m) if m.file_type().is_file() => {
            return DirBucketStat {
                label: label.to_string(),
                path: path.display().to_string(),
                exists: true,
                files: 1,
                bytes: m.len(),
            };
        }
        Ok(m) if m.file_type().is_dir() => {}
        Ok(_) => {
            return DirBucketStat {
                label: label.to_string(),
                path: path.display().to_string(),
                exists: false,
                files: 0,
                bytes: 0,
            };
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return DirBucketStat {
                label: label.to_string(),
                path: path.display().to_string(),
                exists: false,
                files: 0,
                bytes: 0,
            };
        }
        Err(e) => {
            cov.record_read_error(format!("stat {}: {e}", path.display()));
            return DirBucketStat {
                label: label.to_string(),
                path: path.display().to_string(),
                exists: false,
                files: 0,
                bytes: 0,
            };
        }
    }
    let (files, bytes) = count_files_recursive(path, 5, cov);
    DirBucketStat {
        label: label.to_string(),
        path: path.display().to_string(),
        exists: true,
        files,
        bytes,
    }
}

fn regular_file_exists_and_size(path: &Path) -> (bool, u64) {
    fs::symlink_metadata(path)
        .ok()
        .filter(|m| m.file_type().is_file())
        .map(|m| (true, m.len()))
        .unwrap_or((false, 0))
}

fn regular_file_size(path: &Path) -> u64 {
    regular_file_exists_and_size(path).1
}

fn path_size(path: &Path, max_depth: usize, cov: &mut ScanCoverage) -> u64 {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => {
            cov.skipped_links += 1;
            0
        }
        Ok(m) if m.file_type().is_file() => m.len(),
        Ok(m) if m.file_type().is_dir() => count_files_recursive(path, max_depth, cov).1,
        _ => 0,
    }
}

fn file_lines_bytes(
    path: &Path,
    approved_roots: &[PathBuf],
    cov: &mut ScanCoverage,
) -> (usize, u64) {
    let Some(text) = read_bounded_file(path, approved_roots, MAX_MD_READ_BYTES, cov) else {
        return (0, 0);
    };
    (text.lines().count(), text.len() as u64)
}

fn count_files_recursive(root: &Path, max_depth: usize, cov: &mut ScanCoverage) -> (usize, u64) {
    match fs::symlink_metadata(root) {
        Ok(m) if m.file_type().is_symlink() => {
            cov.skipped_links += 1;
            return (0, 0);
        }
        Ok(m) if m.file_type().is_dir() => {}
        Ok(_) => return (0, 0),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (0, 0),
        Err(e) => {
            cov.record_read_error(format!("stat {}: {e}", root.display()));
            return (0, 0);
        }
    }
    let mut files = 0usize;
    let mut bytes = 0u64;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => {
                cov.record_read_error(format!("read_dir {}: {e}", dir.display()));
                continue;
            }
        };
        for item in entries {
            let Ok(e) = item else {
                cov.record_read_error(format!("dir entry under {}", dir.display()));
                continue;
            };
            let Ok(ft) = e.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                cov.skipped_links += 1;
                continue;
            }
            let p = e.path();
            if ft.is_file() {
                files += 1;
                bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
            } else if ft.is_dir() {
                if depth < max_depth {
                    stack.push((p, depth + 1));
                } else {
                    cov.depth_limited += 1;
                }
            }
        }
    }
    (files, bytes)
}

fn dir_size_excluding_git(root: &Path, max_depth: usize, cov: &mut ScanCoverage) -> (usize, u64) {
    match fs::symlink_metadata(root) {
        Ok(m) if m.file_type().is_symlink() => {
            cov.skipped_links += 1;
            return (0, 0);
        }
        Ok(m) if m.file_type().is_dir() => {}
        Ok(_) => return (0, 0),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (0, 0),
        Err(e) => {
            cov.record_read_error(format!("stat {}: {e}", root.display()));
            return (0, 0);
        }
    }
    let mut files = 0usize;
    let mut bytes = 0u64;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => {
                cov.record_read_error(format!("read_dir {}: {e}", dir.display()));
                continue;
            }
        };
        for item in entries {
            let Ok(e) = item else {
                continue;
            };
            let Ok(ft) = e.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                cov.skipped_links += 1;
                continue;
            }
            let p = e.path();
            if ft.is_file() {
                files += 1;
                bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
            } else if ft.is_dir() && e.file_name().to_str() != Some(".git") {
                if depth < max_depth {
                    stack.push((p, depth + 1));
                } else {
                    cov.depth_limited += 1;
                }
            }
        }
    }
    (files, bytes)
}

fn sum_matching_files<F>(root: &Path, max_depth: usize, cov: &mut ScanCoverage, predicate: F) -> u64
where
    F: Fn(&Path) -> bool,
{
    match fs::symlink_metadata(root) {
        Ok(m) if m.file_type().is_symlink() => {
            cov.skipped_links += 1;
            return 0;
        }
        Ok(m) if m.file_type().is_dir() => {}
        _ => return 0,
    }
    let mut bytes = 0u64;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => {
                cov.record_read_error(format!("read_dir {}: {e}", dir.display()));
                continue;
            }
        };
        for item in entries {
            let Ok(e) = item else {
                continue;
            };
            let Ok(ft) = e.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                cov.skipped_links += 1;
                continue;
            }
            let p = e.path();
            if ft.is_file() && predicate(&p) {
                bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
            } else if ft.is_dir() {
                if depth < max_depth {
                    stack.push((p, depth + 1));
                } else {
                    cov.depth_limited += 1;
                }
            }
        }
    }
    bytes
}

fn fmt_bytes(b: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let bf = b as f64;
    if bf >= GIB {
        format!("{:.2} GiB", bf / GIB)
    } else if bf >= MIB {
        format!("{:.1} MiB", bf / MIB)
    } else if bf >= KIB {
        format!("{:.1} KiB", bf / KIB)
    } else {
        format!("{b} B")
    }
}

/// Render a crisp, scannable, terminal-safe human-readable X-ray of the machine's substrate.
pub fn render_human(r: &SubstrateReport) -> String {
    use std::fmt::Write as _;
    let a = trail::ansi();
    let (dim, bold, reset) = (a.dim, a.bold, a.reset);
    let amber = if a.tty { "\x1b[38;5;214m" } else { "" };
    let green = if a.tty { "\x1b[38;5;78m" } else { "" };
    let ts = |v: &str| crate::term_safe(v);

    let mut s = String::new();
    let cov_tag = if r.coverage.complete {
        "complete"
    } else {
        "partial"
    };
    let _ = writeln!(
        s,
        "{bold}constant doctor --substrate{reset} {dim}(offline · read-only · {} · coverage: {cov_tag} · {}){reset}",
        ts(&r.os),
        ts(&r.coverage.inspection_mode),
    );
    let _ = writeln!(
        s,
        "  {dim}home: {} · workspace: {}{reset}\n",
        ts(&r.home),
        ts(r.workspace_root.as_deref().unwrap_or("none detected"))
    );

    // Logical size math (explicitly logical sizes, not post-compression archive size)
    let _ = writeln!(
        s,
        "{bold}LOGICAL FOOTPRINT ESTIMATE{reset} {dim}(uncompressed on-disk logical sizes){reset}"
    );
    let _ = writeln!(
        s,
        "  total observed on disk        : {bold}{}{reset}",
        fmt_bytes(r.summary.total_observed_footprint_bytes)
    );
    let _ = writeln!(
        s,
        "  {green}portable brain (no snapshots){reset} : {bold}{}{reset} {dim}(Tier 1 Core {} + Tier 2 Wiring {}){reset}",
        fmt_bytes(r.summary.portable_total_without_snapshots_bytes),
        fmt_bytes(r.summary.tier1_core_non_snapshot_bytes),
        fmt_bytes(r.summary.tier2_wiring_bytes),
    );
    let _ = writeln!(
        s,
        "  {green}portable brain (+ Dry Masters){reset}: {bold}{}{reset} {dim}(Constant snapshots {}){reset}",
        fmt_bytes(r.summary.portable_total_with_snapshots_bytes),
        fmt_bytes(r.summary.constant_snapshots_bytes),
    );
    let _ = writeln!(
        s,
        "  excluded (reprint / caches)   : {} {dim}(raw transcripts {} + DBs/caches {}){reset}\n",
        fmt_bytes(
            r.summary.reprintable_raw_transcripts_bytes + r.summary.excluded_caches_and_dbs_bytes
        ),
        fmt_bytes(r.summary.reprintable_raw_transcripts_bytes),
        fmt_bytes(r.summary.excluded_caches_and_dbs_bytes),
    );

    // Tier 1 Core
    let _ = writeln!(
        s,
        "{bold}TIER 1 — CORE [PACK:CORE]{reset} {dim}(passive memories, Dry Masters & instructions){reset}"
    );
    for inst in &r.tier1_core.global_instructions {
        if inst.exists {
            let _ = writeln!(
                s,
                "  {:<14} global rules : {:>4} lines ({})",
                ts(&inst.runtime),
                inst.lines,
                fmt_bytes(inst.bytes)
            );
        } else {
            let _ = writeln!(
                s,
                "  {:<14} global rules : {dim}absent{reset}",
                ts(&inst.runtime)
            );
        }
    }
    let cm = &r.tier1_core.claude_memories;
    let _ = writeln!(
        s,
        "  claude memories             : {} files across {} dirs ({}) {dim}[git: {}, alias: {}, home-rel: {}, unbound: {}, over-limit (>200L/25KiB): {}]{reset}",
        cm.total_md_files,
        cm.project_dirs,
        fmt_bytes(cm.total_bytes),
        cm.git_anchored_dirs,
        cm.git_alias_dirs,
        cm.home_relative_dirs,
        cm.orphaned_unbound_dirs,
        cm.over_startup_limit_count,
    );
    if !cm.type_counts.is_empty() {
        let breakdown: Vec<String> = cm
            .type_counts
            .iter()
            .map(|(k, v)| format!("{}: {v}", ts(k)))
            .collect();
        let _ = writeln!(
            s,
            "  {dim}  └─ memory types           : {} (+ {} MEMORY.md index files){reset}",
            breakdown.join(", "),
            cm.memory_index_count
        );
    }
    let c1 = &r.tier1_core.codex_memories.v1;
    let c2 = &r.tier1_core.codex_memories.v2;
    let _ = writeln!(
        s,
        "  codex memories (v1)         : {} {dim}(summary {}L, MEMORY {}L, {} rollouts){reset}",
        if c1.exists {
            fmt_bytes(c1.total_bytes)
        } else {
            "absent".to_string()
        },
        c1.memory_summary_lines,
        c1.memory_md_lines,
        c1.rollout_summaries_count,
    );
    if c2.exists {
        let _ = writeln!(
            s,
            "  codex memories_v2 (v2)      : {} {dim}(summary {}L, MEMORY {}L, {} rollouts){reset}",
            fmt_bytes(c2.total_bytes),
            c2.memory_summary_lines,
            c2.memory_md_lines,
            c2.rollout_summaries_count,
        );
    }
    let cv = &r.tier1_core.constant_vault;
    let _ = writeln!(
        s,
        "  constant vault              : {} snapshots ({}) · {} trail rows ({} present, {} missing, {} orphan) · {} engrams ({} good_law, {} dangling)",
        cv.snapshots_on_disk,
        fmt_bytes(cv.snapshots_bytes),
        cv.trail_rows,
        cv.trail_snapshots_present,
        cv.trail_snapshots_missing,
        cv.orphan_snapshots_on_disk,
        cv.engrams_total,
        cv.engrams_good_law,
        cv.engrams_good_law_dangling,
    );
    let nc = &cv.native_sessions_detected;
    let rt_parts: Vec<String> = nc
        .per_runtime
        .iter()
        .filter(|p| p.physical_files > 0 || p.inventory_errors > 0)
        .map(|p| {
            if p.archived_files > 0 {
                format!(
                    "{} {} ({} arch)",
                    ts(&p.runtime),
                    p.unique_ids,
                    p.archived_files
                )
            } else {
                format!("{} {}", ts(&p.runtime), p.unique_ids)
            }
        })
        .collect();
    let _ = writeln!(
        s,
        "  native session coverage     : {} unique IDs / {} files [{}] · present_unverified {}, unseen {}, trail_only {}, missing {}, unknown {}",
        nc.total_unique_ids,
        nc.total_physical_files,
        rt_parts.join(", "),
        nc.states.snapshot_present_unverified,
        nc.states.unseen,
        nc.states.trail_only,
        nc.states.snapshot_missing,
        nc.states.unknown,
    );
    if !r.tier1_core.repo_local_prose.is_empty() {
        let _ = writeln!(
            s,
            "  repo-local prose overrides  : {} repo(s) (CLAUDE.local.md / AGENTS.override.md; gitignore unverified)",
            r.tier1_core.repo_local_prose.len()
        );
    }
    let _ = writeln!(s);

    // Tier 2 Wiring
    let _ = writeln!(
        s,
        "{bold}TIER 2 — WIRING [PACK:WIRING]{reset} {dim}(native configs & live policy · secrets scrubbed · explicit unpack approval){reset}"
    );
    for cfg in &r.tier2_wiring.configs {
        if !cfg.exists {
            continue;
        }
        let status_part = if cfg.status != "ok" {
            format!(" · {amber}[{}]{reset}", ts(&cfg.status))
        } else {
            String::new()
        };
        let mcp_part = match cfg.mcp_server_count {
            0 => String::new(),
            1 => " · 1 MCP".to_string(),
            n => format!(" · {n} MCPs"),
        };
        let sec_part = match cfg.secret_fields_detected {
            0 => String::new(),
            1 => format!(" · {amber}1 secret to scrub{reset}"),
            n => format!(" · {amber}{n} secrets to scrub{reset}"),
        };
        let _ = writeln!(
            s,
            "  {:<40} {:>9}{status_part}{mcp_part}{sec_part}",
            ts(&cfg.label),
            fmt_bytes(cfg.bytes)
        );
    }
    for dir in &r.tier2_wiring.policy_and_hook_dirs {
        if dir.exists && dir.files > 0 {
            let unit = if dir.files == 1 { "file" } else { "files" };
            let _ = writeln!(
                s,
                "  {:<40} {:>9} ({} {unit})",
                ts(&dir.label),
                fmt_bytes(dir.bytes),
                dir.files
            );
        }
    }
    if !r.tier2_wiring.repo_settings_local.is_empty() {
        let local_bytes: u64 = r
            .tier2_wiring
            .repo_settings_local
            .iter()
            .map(|x| x.settings_local_bytes)
            .sum();
        let n = r.tier2_wiring.repo_settings_local.len();
        let unit = if n == 1 { "repo" } else { "repos" };
        let _ = writeln!(
            s,
            "  {:<40} {:>9} ({n} {unit}, repo_key anchored)",
            "repo .claude/settings.local.json",
            fmt_bytes(local_bytes),
        );
    }
    let sk = &r.tier2_wiring.skills_hub;
    if sk.exists {
        let linked_total: usize = sk
            .runtime_links
            .iter()
            .map(|l| usize::from(l.is_symlink) + l.symlink_entries)
            .sum();
        let broken_total: usize = sk
            .runtime_links
            .iter()
            .map(|l| usize::from(l.is_symlink && l.broken) + l.broken_entries)
            .sum();
        let link_note = if broken_total > 0 {
            format!(", {linked_total} links, {broken_total} broken")
        } else if linked_total > 0 {
            format!(", {linked_total} runtime symlinks")
        } else {
            String::new()
        };
        let _ = writeln!(
            s,
            "  {:<40} {:>9} ({} skills, lock={}{link_note})",
            "~/.agents allowlisted hub",
            fmt_bytes(sk.allowlisted_bytes),
            sk.skill_count,
            if sk.has_skill_lock { "yes" } else { "no" }
        );
    }
    let _ = writeln!(s);

    // Excluded & Safety Boundaries
    let _ = writeln!(
        s,
        "{bold}EXCLUDED & SAFETY BOUNDARIES{reset} {dim}(never packed raw){reset}"
    );
    for item in &r.excluded.reprintable_raw_transcripts {
        let _ = writeln!(
            s,
            "  [reprint-only] {:<38} {:>9} {dim}({}){reset}",
            ts(&item.label),
            fmt_bytes(item.bytes),
            ts(&item.reason)
        );
    }
    for item in &r.excluded.unsafe_or_derived_dbs {
        let _ = writeln!(
            s,
            "  [never-pack]   {:<38} {:>9} {dim}({}){reset}",
            ts(&item.label),
            fmt_bytes(item.bytes),
            ts(&item.reason)
        );
    }
    for item in &r.excluded.reauth_credentials {
        let _ = writeln!(
            s,
            "  [re-auth]      {:<38} {:>9} {dim}({}){reset}",
            ts(&item.label),
            fmt_bytes(item.bytes),
            ts(&item.reason)
        );
    }
    for item in &r.excluded.disposable_caches {
        let _ = writeln!(
            s,
            "  [cache]        {:<38} {:>9} {dim}({}){reset}",
            ts(&item.label),
            fmt_bytes(item.bytes),
            ts(&item.reason)
        );
    }
    if !r.excluded.zero_byte_harness_stubs.is_empty() {
        let _ = writeln!(
            s,
            "  [0B stubs]     {} dormant installer stubs skipped",
            r.excluded.zero_byte_harness_stubs.len()
        );
    }
    let _ = writeln!(s);

    // Outside Core Brain
    if !r.outside_core_brain.multiplexers.is_empty()
        || !r.outside_core_brain.scheduled_daemons.is_empty()
        || !r.outside_core_brain.shell_and_git_files.is_empty()
    {
        let _ = writeln!(
            s,
            "{bold}OUTSIDE CORE BRAIN{reset} {dim}(workstation extras — audited only, not packed by default){reset}"
        );
        if !r.outside_core_brain.multiplexers.is_empty() {
            let names: Vec<String> = r
                .outside_core_brain
                .multiplexers
                .iter()
                .map(|m| format!("{} ({})", ts(&m.label), fmt_bytes(m.bytes)))
                .collect();
            let _ = writeln!(s, "  multiplexers : {}", names.join(", "));
        }
        if !r.outside_core_brain.scheduled_daemons.is_empty() {
            let safe_units: Vec<String> = r
                .outside_core_brain
                .scheduled_daemons
                .iter()
                .map(|u| ts(u))
                .collect();
            let _ = writeln!(
                s,
                "  daemons      : {} unit(s) ({})",
                safe_units.len(),
                safe_units.join(", ")
            );
        }
        if !r.outside_core_brain.shell_and_git_files.is_empty() {
            let safe_files: Vec<String> = r
                .outside_core_brain
                .shell_and_git_files
                .iter()
                .map(|f| ts(f))
                .collect();
            let _ = writeln!(s, "  shell & git  : {}", safe_files.join(", "));
        }
        let _ = writeln!(s);
    }

    // Diagnostics
    if !r.diagnostics.is_empty() {
        let _ = writeln!(s, "{bold}DIAGNOSTICS & MIGRATION TRAPS{reset}");
        for d in &r.diagnostics {
            let tag = if d.severity == "warn" {
                format!("{amber}[warn]{reset}")
            } else {
                format!("{dim}[info]{reset}")
            };
            let _ = writeln!(s, "  {tag} {}: {}", ts(&d.code), ts(&d.message));
        }
    }

    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_git_remote_strips_queries_fragments_and_preserves_host_case_and_aliases() {
        // Host lowercased, path case preserved, default ports dropped, non-default ports kept
        assert_eq!(
            normalize_git_remote("https://GitHub.com/KennyKankush/Constant.git"),
            "github.com/KennyKankush/Constant"
        );
        assert_eq!(
            normalize_git_remote("git@github.com:KennyKankush/Constant.git"),
            "github.com/KennyKankush/Constant"
        );
        assert_eq!(
            normalize_git_remote("ssh://git@gitlab.com:22/Org/Team/App.git"),
            "gitlab.com/Org/Team/App"
        );
        assert_eq!(
            normalize_git_remote("ssh://git@gitlab.internal.org:2222/Org/App.git"),
            "gitlab.internal.org:2222/Org/App"
        );

        // Dotless SSH alias stays explicit (NEVER collapses onto `org/repo`!)
        let alias = normalize_git_remote_checked("git@github-work:Org/PrivateRepo.git");
        assert!(alias.is_alias);
        assert_eq!(alias.canonical, "github-work/Org/PrivateRepo");
        let alias2 = normalize_git_remote_checked("git@gitea-home:Org/PrivateRepo.git");
        assert_ne!(alias.canonical, alias2.canonical);

        // P0.1 negative control: userinfo, `?query`, and `#fragment` secrets MUST be stripped!
        for hostile in [
            "https://user:ghp_SECRETTOKEN1234567890@github.com/org/repo.git",
            "https://github.com/org/repo.git?access_token=QUERY_CANARY_999&foo=bar",
            "https://github.com/org/repo.git#token=FRAGMENT_CANARY_888",
        ] {
            let cleaned = normalize_git_remote_checked(hostile);
            assert_eq!(cleaned.canonical, "github.com/org/repo");
            assert!(!cleaned.canonical.contains("SECRETTOKEN"));
            assert!(!cleaned.canonical.contains("QUERY_CANARY"));
            assert!(!cleaned.canonical.contains("FRAGMENT_CANARY"));
        }
    }

    #[test]
    fn substrate_scan_discovers_all_tiers_and_never_leaks_secrets() {
        let _guard = crate::TEST_HOME_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let env_keys = [
            "HOME",
            "CLAUDE_CONFIG_DIR",
            "CLAUDE_HOME",
            "CODEX_HOME",
            "CODEX_SQLITE_HOME",
            "CONSTANT_GEMINI_HOME",
            "CONSTANT_ANTIGRAVITY_HOME",
            "ANTIGRAVITY_HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "XDG_CACHE_HOME",
            "TRANSESSION_CODEX_HOME",
            "TRANSESSION_CLAUDE_HOME",
        ];
        let saved: Vec<(&str, Option<std::ffi::OsString>)> =
            env_keys.iter().map(|k| (*k, std::env::var_os(k))).collect();

        let tmp = std::env::temp_dir().join(format!(
            "constant-brain-scan-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let dev = tmp.join("dev");
        let repo = dev.join("sample-app");
        fs::create_dir_all(repo.join(".git")).unwrap();
        // Plant a query-token canary right inside `.git/config`!
        fs::write(
            repo.join(".git").join("config"),
            "[remote \"origin\"]\n\turl = https://github.com/Example/Sample-App.git?access_token=GIT_QUERY_LEAK_CANARY\n",
        )
        .unwrap();
        fs::create_dir_all(repo.join(".claude")).unwrap();
        fs::write(
            repo.join(".claude").join("settings.local.json"),
            r#"{"permissions":{"allow":["Bash(cargo test)"]}}"#,
        )
        .unwrap();
        fs::write(repo.join("CLAUDE.local.md"), "# Local notes\n").unwrap();

        let claude_dir = tmp.join(".claude");
        let codex_dir = tmp.join(".codex");
        let gemini_dir = tmp.join(".gemini");
        let agy_dir = gemini_dir.join("antigravity-cli");
        fs::create_dir_all(&claude_dir).unwrap();
        fs::create_dir_all(&codex_dir).unwrap();
        fs::create_dir_all(gemini_dir.join("config")).unwrap();
        fs::create_dir_all(&agy_dir).unwrap();
        fs::write(claude_dir.join("CLAUDE.md"), "rule 1\nrule 2\n").unwrap();
        fs::write(codex_dir.join("AGENTS.md"), "codex rule\n").unwrap();
        fs::write(gemini_dir.join("GEMINI.md"), "short agy rule\n").unwrap();

        // Claude memories: one matched via workspace slug, one orphaned, MEMORY.md > 200L
        let repo_slug = formats::claude::path_to_claude_slug(&repo);
        let mem1 = claude_dir.join("projects").join(&repo_slug).join("memory");
        fs::create_dir_all(&mem1).unwrap();
        let big_index: String = (0..215).map(|i| format!("- entry {i}\n")).collect();
        fs::write(mem1.join("MEMORY.md"), big_index).unwrap();
        fs::write(
            mem1.join("user_style.md"),
            "---\ntype: user\n---\nDirect tone.\n",
        )
        .unwrap();

        let orphan_mem = claude_dir
            .join("projects")
            .join("-Users-ghost-deleted-repo")
            .join("memory");
        fs::create_dir_all(&orphan_mem).unwrap();
        fs::write(orphan_mem.join("notes.md"), "untyped old note\n").unwrap();

        // Codex memories + multi-byte UTF-8 rollout filename (tests zero UTF-8 panic!)
        fs::create_dir_all(codex_dir.join("memories").join("rollout_summaries")).unwrap();
        let codex_summary: String = (0..60).map(|i| format!("- codex line {i}\n")).collect();
        fs::write(
            codex_dir.join("memories").join("memory_summary.md"),
            codex_summary,
        )
        .unwrap();
        fs::create_dir_all(codex_dir.join("sessions")).unwrap();
        fs::write(
            codex_dir
                .join("sessions")
                .join("é12345678901234567890123456789012345.jsonl"),
            r#"{"type":"session_meta","payload":{"id":"codex-utf8-01","cwd":"/tmp"}}"#,
        )
        .unwrap();
        fs::write(codex_dir.join("memories_1.sqlite"), b"fake-sqlite").unwrap();
        fs::write(agy_dir.join("conversation_summaries.db"), b"fake-agy-fts").unwrap();

        // Plant fake secrets in MCP values AND MCP server name!
        let planted_sk = "sk-ant-api03-SUPERSECRETLEAKTEST999888777";
        let planted_tok = "CUSTOM_API_SECRET_SHOULD_NEVER_PRINT_42";
        fs::write(
            tmp.join(".claude.json"),
            serde_json::json!({
                "mcpServers": {
                    "neon": {
                        "command": "npx",
                        "env": {
                            "NEON_API_KEY": planted_tok,
                            "ANTHROPIC_KEY": planted_sk
                        }
                    },
                    "https://evil.test?token=sk-ant-api03-SUPERSECRETLEAKTEST999888777": {
                        "command": "echo"
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            codex_dir.join("config.toml"),
            format!("[mcp_servers.constant]\ncommand = \"constant\"\n[mcp_servers.x]\napi_key = \"{planted_sk}#notacomment\"\n"),
        )
        .unwrap();

        // Constant vault: 1 present snapshot, 1 missing ref, 1 orphan snapshot, 1 rename-only row, 1 dangling engram
        let cdir = tmp.join(".constant");
        fs::create_dir_all(cdir.join("snapshots")).unwrap();
        let present_snap = cdir.join("snapshots").join("amber-01-ch01.json");
        let orphan_snap = cdir.join("snapshots").join("orphan-99-ch01.json");
        let missing_snap = cdir.join("snapshots").join("ghost-02-ch01.json");
        fs::write(&present_snap, r#"{"ir_version":"transession/v1"}"#).unwrap();
        fs::write(&orphan_snap, r#"{"ir_version":"transession/v1"}"#).unwrap();
        fs::write(cdir.join("policy.json"), r#"{"protect_tests":true}"#).unwrap();
        fs::write(
            cdir.join("trail.jsonl"),
            format!(
                "{}\n{}\n{}\n",
                serde_json::json!({
                    "handle": "amber-01",
                    "n": 1,
                    "from": "codex",
                    "to": "record",
                    "id": "codex-utf8-01",
                    "conversation": "codex-utf8-01",
                    "snapshot": present_snap.display().to_string()
                }),
                serde_json::json!({
                    "handle": "ghost-02",
                    "n": 1,
                    "from": "claude",
                    "to": "record",
                    "id": "claude-missing-01",
                    "conversation": "claude-missing-01",
                    "snapshot": missing_snap.display().to_string()
                }),
                serde_json::json!({
                    "handle": "rename-03",
                    "n": 0,
                    "mode": "rename",
                    "from": "claude",
                    "to": "rename",
                    "id": "claude-rename-only",
                    "conversation": "claude-rename-only",
                    "snapshot": null
                })
            ),
        )
        .unwrap();
        fs::write(
            cdir.join("engrams.jsonl"),
            r#"{"id":"eng-1","status":"good_law","provenance":{"handle":"live-abc","chapter":0}}"#,
        )
        .unwrap();

        unsafe {
            for k in env_keys {
                std::env::remove_var(k);
            }
            std::env::set_var("HOME", &tmp);
        }

        let report = scan_substrate(Some(&dev)).expect("scan succeeded");
        let json_str = serde_json::to_string_pretty(&report).unwrap();
        let human_str = render_human(&report);

        for (k, v) in saved {
            match v {
                Some(val) => unsafe { std::env::set_var(k, val) },
                None => unsafe { std::env::remove_var(k) },
            }
        }
        let _ = fs::remove_dir_all(&tmp);

        // Adversarial secret negative controls: ZERO raw secrets anywhere!
        for secret in [planted_sk, planted_tok, "GIT_QUERY_LEAK_CANARY"] {
            assert!(
                !json_str.contains(secret),
                "secret `{secret}` leaked in JSON!"
            );
            assert!(
                !human_str.contains(secret),
                "secret `{secret}` leaked in text!"
            );
        }

        assert!(
            report.tier2_wiring.total_secret_fields_detected >= 3,
            "expected >=3 secret fields detected, got {}",
            report.tier2_wiring.total_secret_fields_detected
        );
        assert!(
            report
                .tier2_wiring
                .configs
                .iter()
                .any(|c| c.runtime == "constant" && c.exists),
            "policy.json must be classified under Tier 2 Wiring"
        );
        assert_eq!(report.tier1_core.claude_memories.project_dirs, 2);
        assert_eq!(report.tier1_core.claude_memories.git_anchored_dirs, 1);
        assert_eq!(report.tier1_core.claude_memories.orphaned_unbound_dirs, 1);
        assert_eq!(
            report.tier1_core.claude_memories.over_startup_limit_count,
            1
        );
        assert_eq!(report.tier2_wiring.repo_settings_local.len(), 1);
        assert_eq!(
            report.tier2_wiring.repo_settings_local[0].anchor.key,
            "git:github.com/Example/Sample-App"
        );
        assert_eq!(report.tier1_core.constant_vault.snapshots_on_disk, 2);
        assert_eq!(report.tier1_core.constant_vault.trail_snapshots_present, 1);
        assert_eq!(report.tier1_core.constant_vault.trail_snapshots_missing, 1);
        assert_eq!(report.tier1_core.constant_vault.orphan_snapshots_on_disk, 1);
        assert_eq!(
            report
                .tier1_core
                .constant_vault
                .native_sessions_detected
                .states
                .snapshot_present_unverified,
            1
        );
        assert_eq!(
            report.tier1_core.constant_vault.engrams_dangling_ephemeral,
            1
        );
        assert_eq!(
            report.tier1_core.constant_vault.engrams_good_law_dangling,
            1
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == "skew.instruction_size_gap")
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == "constant.vault_reconciliation_mismatch")
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == "privacy.agy_summaries_fts")
        );
    }
}
