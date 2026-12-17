//! Typed Tier 2 Wiring sanitization pipeline, `PathRef` / `SecretRef` IR,
//! independent residual secret inspection, Constant managed-block stripping,
//! Codex `toml_edit` sanitizer/patcher, restricted Starlark `.rules` grammar,
//! allowlisted `.claude.json` reconstruction, and `SkillLink` discovery.
//!
//! Security boundary:
//! ```text
//! approved source
//!     → bounded O_NOFOLLOW read
//!     → format-specific parser (no duplicate JSON keys / toml_edit / literal Starlark)
//!     → allowed-field extraction
//!     → typed SecretRef replacement
//!     → typed PathRef conversion (NEVER blind recursive $HOME string replace!)
//!     → independent residual secret scan
//!     → serialize & reparse verification
//!     → portable member (or 0 payload bytes on rejection!)
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use toml_edit::{DocumentMut, Item, Table, Value as TomlValue};

use crate::alembic::sha256;
use crate::brain::archive::{
    ArtifactOutcome, SecretRef, SkillLink, SkillLinkState, parse_json_value_no_duplicate_keys,
    validate_logical_path,
};
use crate::brain::bindings::BindingsStore;

pub const PATH_REF_TAG: &str = "$constant_path";

/// Structured portable path reference for executable configs (never blind
/// recursive `/Users/<name>` string substitution).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PathRef {
    Home {
        relative: String,
    },
    RuntimeHome {
        runtime: String,
        relative: String,
    },
    Repo {
        repo_key: String,
        relative: String,
    },
    SkillsHub {
        relative: String,
    },
    Executable {
        logical_name: String,
        source_hint: String,
    },
    ExternalUnresolved {
        source_hint: String,
    },
}

/// Source-side path resolution context used while packing (strictly read-only).
pub struct SourcePathContext {
    pub home: PathBuf,
    pub claude_home: PathBuf,
    pub codex_home: PathBuf,
    pub gemini_home: PathBuf,
    pub opencode_config_home: PathBuf,
    pub skills_hub: PathBuf,
    /// Known local checkout paths -> `repo_key` (canonicalized + raw forms).
    pub repo_paths: Vec<(PathBuf, String)>,
}

/// Destination-side path resolution context used while unpacking/applying.
pub struct DestPathContext<'a> {
    pub home: PathBuf,
    pub claude_home: PathBuf,
    pub codex_home: PathBuf,
    pub gemini_home: PathBuf,
    pub opencode_config_home: PathBuf,
    pub skills_hub: PathBuf,
    pub bindings: &'a BindingsStore,
}

impl SourcePathContext {
    pub fn classify_path(&self, raw: &str, is_executable: bool) -> Option<PathRef> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        // Expand `~/` shorthand relative to source home, or classify bare commands
        // in executable fields so missing destination commands disable their servers (P1-05).
        let expanded = if let Some(rest) = trimmed.strip_prefix("~/") {
            self.home.join(rest)
        } else if trimmed.starts_with('/') {
            PathBuf::from(trimmed)
        } else if is_executable
            && !trimmed.contains('/')
            && !trimmed.contains('\\')
            && !trimmed.contains(' ')
            && !trimmed.starts_with("${")
            && !trimmed.starts_with("{env:")
        {
            return Some(PathRef::Executable {
                logical_name: trimmed.to_string(),
                source_hint: trimmed.to_string(),
            });
        } else {
            return None;
        };

        // 1. Skills hub (`~/.agents/skills/...`).
        if let Some(rel) = strip_prefix_rel(&expanded, &self.skills_hub) {
            return Some(PathRef::SkillsHub { relative: rel });
        }

        // 2. Runtime homes (check before generic `$HOME`).
        for (rt, root) in [
            ("claude", &self.claude_home),
            ("codex", &self.codex_home),
            ("gemini", &self.gemini_home),
            ("opencode", &self.opencode_config_home),
        ] {
            if let Some(rel) = strip_prefix_rel(&expanded, root) {
                return Some(PathRef::RuntimeHome {
                    runtime: rt.to_string(),
                    relative: rel,
                });
            }
        }

        // 3. Known Git repos (longest matching checkout prefix first).
        let mut best_repo: Option<(usize, String, String)> = None;
        for (checkout, repo_key) in &self.repo_paths {
            if let Some(rel) = strip_prefix_rel(&expanded, checkout) {
                let len = checkout.as_os_str().len();
                if best_repo.as_ref().is_none_or(|(b, _, _)| len > *b) {
                    best_repo = Some((len, repo_key.clone(), rel));
                }
            }
        }
        if let Some((_, repo_key, relative)) = best_repo {
            return Some(PathRef::Repo { repo_key, relative });
        }

        // 4. Generic `$HOME/...`.
        if let Some(rel) = strip_prefix_rel(&expanded, &self.home) {
            return Some(PathRef::Home { relative: rel });
        }

        // 5. Well-known system/homebrew/tool executable path (e.g. `/opt/homebrew/bin/node`).
        if is_executable
            && let Some(fname) = expanded.file_name().and_then(|n| n.to_str())
            && !fname.is_empty()
            && matches!(
                expanded.parent().and_then(|p| p.to_str()),
                Some(
                    "/opt/homebrew/bin" | "/usr/local/bin" | "/usr/bin" | "/bin" | "/opt/local/bin"
                )
            )
        {
            return Some(PathRef::Executable {
                logical_name: fname.to_string(),
                source_hint: trimmed.to_string(),
            });
        }

        // 6. Anything else absolute outside home/known repos stays explicitly unresolved!
        Some(PathRef::ExternalUnresolved {
            source_hint: trimmed.to_string(),
        })
    }
}

fn strip_prefix_rel(path: &Path, root: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let mut parts = Vec::new();
    for c in rel.components() {
        match c {
            std::path::Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    Some(parts.join("/"))
}

impl DestPathContext<'_> {
    /// Resolve a portable `PathRef` to a destination filesystem string.
    /// Returns `Ok(Some(resolved))` if safely bound/resolved, or `Ok(None)` if
    /// unresolved (e.g. uncloned repo, missing executable, external path).
    pub fn resolve(&self, pref: &PathRef) -> Result<Option<String>> {
        match pref {
            PathRef::Home { relative } => {
                if relative.is_empty() {
                    return Ok(Some(self.home.display().to_string()));
                }
                validate_logical_path(relative)?;
                Ok(Some(self.home.join(relative).display().to_string()))
            }
            PathRef::RuntimeHome { runtime, relative } => {
                let base = match runtime.as_str() {
                    "claude" => &self.claude_home,
                    "codex" => &self.codex_home,
                    "gemini" => &self.gemini_home,
                    "opencode" => &self.opencode_config_home,
                    other => bail!("unknown runtime `{other}` in PathRef"),
                };
                if relative.is_empty() {
                    return Ok(Some(base.display().to_string()));
                }
                validate_logical_path(relative)?;
                Ok(Some(base.join(relative).display().to_string()))
            }
            PathRef::Repo { repo_key, relative } => {
                let Some(binding) = self.bindings.find_by_repo_key(repo_key) else {
                    return Ok(None);
                };
                // Live-revalidate approved binding fingerprint before resolving paths to it (P1-10)!
                let base = PathBuf::from(&binding.checkout);
                if !base.is_dir() {
                    return Ok(None);
                }
                if binding.fingerprint_sha256 != "manual" {
                    let live_ok = crate::brain::bindings::fingerprint_repo(
                        &base,
                        &self.home,
                        &self.bindings.remote_aliases,
                    )
                    .is_ok_and(|fp| fp.fingerprint_sha256 == binding.fingerprint_sha256);
                    if !live_ok {
                        return Ok(None);
                    }
                }
                if relative.is_empty() {
                    return Ok(Some(base.display().to_string()));
                }
                validate_logical_path(relative)?;
                Ok(Some(base.join(relative).display().to_string()))
            }
            PathRef::SkillsHub { relative } => {
                if relative.is_empty() {
                    return Ok(Some(self.skills_hub.display().to_string()));
                }
                validate_logical_path(relative)?;
                Ok(Some(self.skills_hub.join(relative).display().to_string()))
            }
            PathRef::Executable { logical_name, .. } => {
                // Safe local lookup on destination PATH (never executes anything).
                // Missing executables stay explicitly unresolved (NEVER fall back to a
                // bare command name that silently executes an unexpected binary — P1-05!).
                Ok(find_on_path(logical_name).map(|found| found.display().to_string()))
            }
            PathRef::ExternalUnresolved { .. } => Ok(None),
        }
    }
}

pub(crate) fn find_on_path(bin: &str) -> Option<PathBuf> {
    if bin.contains('/') || bin.contains('\\') || bin.is_empty() {
        return None;
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(bin);
        if is_existing_executable(&cand) {
            return Some(cand);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Secret detection & deterministic SecretRef slot allocation
// ---------------------------------------------------------------------------

/// Compute a deterministic secret slot ID strictly from `(artifact_id, field_pointer)`
/// — NEVER derived from the secret's value!
pub fn make_secret_slot_id(artifact_id: &str, field_pointer: &str) -> String {
    let digest = sha256::hex_bytes(format!("{artifact_id}\0{field_pointer}").as_bytes());
    format!("CONSTANT_SECRET_{}", digest[..12].to_ascii_uppercase())
}

pub fn secret_placeholder(slot_id: &str) -> String {
    format!("${{{slot_id}}}")
}

/// Normalize a config key or CLI flag name into lowercase snake_case
/// (converting `-` to `_` and splitting camelCase like `accessToken` -> `access_token`,
/// `apiKey` -> `api_key`, `api-key` -> `api_key` — P0-04).
fn normalize_key_snake(key: &str) -> String {
    let mut out = String::with_capacity(key.len() + 4);
    let mut prev_lower_or_digit = false;
    for ch in key.chars() {
        if ch == '-' || ch == '.' || ch == ' ' {
            if !out.ends_with('_') {
                out.push('_');
            }
            prev_lower_or_digit = false;
        } else if ch.is_ascii_uppercase() {
            if prev_lower_or_digit && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
            prev_lower_or_digit = false;
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        }
    }
    out
}

fn is_secret_key_name(key: &str) -> bool {
    let k = normalize_key_snake(key);
    // Explicit non-secret metadata exceptions (never false-positive on token counts / auth mode).
    if matches!(
        k.as_str(),
        "max_tokens"
            | "max_output_tokens"
            | "input_tokens"
            | "output_tokens"
            | "total_tokens"
            | "token_limit"
            | "tokens_used"
            | "auth_mode"
            | "bearer_token_env_var"
            | "env_http_headers"
            | "env_key"
            | "requires_openai_auth"
            | "secret_refs"
    ) {
        return false;
    }
    k.contains("api_key")
        || k.contains("apikey")
        || k.contains("secret")
        || k.contains("password")
        || k.contains("passwd")
        || k == "pwd"
        || k == "authorization"
        || k == "auth_header"
        || k == "x_api_key"
        || k == "x_auth_token"
        || k == "cookie"
        || k == "set_cookie"
        || k.ends_with("_token")
        || k == "token"
        || k.ends_with("_key")
        || k == "access_key"
        || k == "private_key"
        || k == "client_secret"
        || k == "bearer"
        || k == "bearer_token"
        || k == "credential"
        || k == "credentials"
}

/// Unified CLI secret-flag classifier for BOTH standalone (`--client-secret <val>`,
/// `--bearer <val>`, `-k <val>`) and combined (`--client-secret=<val>`, `--bearer=<val>`)
/// arguments across JSON and TOML configs (P0-04).
fn is_secret_flag_name(flag: &str) -> bool {
    let trimmed = flag.trim();
    if trimmed.contains('=') {
        return false;
    }
    if trimmed == "-k" || trimmed == "-p" {
        return true;
    }
    if !trimmed.starts_with('-') {
        return false;
    }
    let stripped = trimmed.trim_start_matches('-');
    !stripped.is_empty() && is_secret_key_name(stripped)
}

/// Strict placeholder check: ONLY pure env-var / Constant secret-slot references with
/// zero surrounding text or embedded payloads qualify (P0-04).
fn is_already_placeholder(val: &str) -> bool {
    let t = val.trim();
    if let Some(inner) = t
        .strip_prefix("${CONSTANT_SECRET_")
        .and_then(|s| s.strip_suffix('}'))
    {
        return !inner.is_empty()
            && inner
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    }
    if let Some(inner) = t.strip_prefix("{env:").and_then(|s| s.strip_suffix('}')) {
        return !inner.is_empty()
            && inner.as_bytes()[0].is_ascii_uppercase()
            && inner
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    }
    if let Some(inner) = t.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        return !inner.is_empty()
            && inner.as_bytes()[0].is_ascii_uppercase()
            && inner
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    }
    if let Some(inner) = t.strip_prefix('$') {
        return inner.len() >= 2
            && inner.as_bytes()[0].is_ascii_uppercase()
            && inner
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    }
    false
}

fn cap_diag(s: String) -> String {
    if s.len() <= 256 {
        s
    } else {
        let mut end = 250;
        while !s.is_char_boundary(end) && end > 0 {
            end -= 1;
        }
        format!("{}...", &s[..end])
    }
}

fn is_existing_executable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        // Verify EFFECTIVE executability for the receiving process's effective UID/GID
        // via `faccessat(AT_FDCWD, ..., X_OK, AT_EACCESS)` (P1-05)!
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        unsafe {
            libc::faccessat(
                libc::AT_FDCWD,
                c_path.as_ptr(),
                libc::X_OK,
                libc::AT_EACCESS,
            ) == 0
        }
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Resolve a command executable string WITHOUT consulting Constant's own working directory (`P1-05`):
/// - Rejects empty strings, strings containing whitespace, or relative path commands (`./foo`, `bin/bar`).
/// - For absolute paths: checks `is_existing_executable(Path::new(cmd))`.
/// - For bare executable names (no `/` or `\`): checks ONLY `find_on_path(cmd)`.
fn resolve_command_executable(cmd: &str) -> Option<String> {
    if cmd.is_empty()
        || cmd.contains(char::is_whitespace)
        || cmd.starts_with("UNRESOLVED_PATH:")
        || cmd.starts_with("{\"$constant_path\":")
        || cmd.contains("${CONSTANT_SECRET_")
    {
        return None;
    }
    let p = Path::new(cmd);
    if p.is_absolute() {
        is_existing_executable(p).then(|| cmd.to_string())
    } else if cmd.contains('/') || cmd.contains('\\') {
        // Relative executable paths depend on runtime-specific working directory -> unresolved!
        None
    } else {
        find_on_path(cmd).map(|found| found.display().to_string())
    }
}

/// Versioned portable top-level allowlist for Claude `settings.json` / `settings.local.json` (`P0-05`).
/// EVERY top-level key outside this explicit allowlist (including `permissions`, `env`,
/// `enabledPlugins`, `extraKnownMarketplaces`, `disableAllHooks`, `enableAllProjectMcpServers`,
/// `enabledMcpjsonServers`, `sandbox`, `statusLine`, `fileSuggestion`, `apiKeyHelper`, and ANY
/// future unknown authorization/execution-authority setting!) is treated as destination-owned
/// and stripped on BOTH sender (`pack.rs`) and receiver (`wiring.rs`).
pub const CLAUDE_PORTABLE_SETTINGS_ALLOWLIST_V1: &[&str] = &[
    "theme",
    "model",
    "alwaysThinkingEnabled",
    "autoMemoryDirectory",
    "includeCoAuthoredBy",
    "cleanupPeriodDays",
    "language",
    "preferredNotifChannel",
    "showTurnDuration",
    "spinnerTipsEnabled",
    "terminalProgressBarEnabled",
    "respectGitignore",
    "plansDirectory",
    "outputStyle",
    "mcpServers",
    "hooks",
];

/// Retain ONLY top-level keys in [`CLAUDE_PORTABLE_SETTINGS_ALLOWLIST_V1`] and strip
/// nested protected authority keys recursively (`P0-05`).
pub fn filter_claude_settings_allowlist(val: &mut Value) {
    if let Some(obj) = val.as_object_mut() {
        obj.retain(|k, _| CLAUDE_PORTABLE_SETTINGS_ALLOWLIST_V1.contains(&k.as_str()));
    }
    strip_json_keys_recursive(val, CLAUDE_PROTECTED_AUTHORITY_KEYS);
}

/// Destination-owned Claude authority, approval, trust, and credential-helper keys (`P0-05`).
/// Shared between `pack.rs` (export sanitization) and `wiring.rs` (receiver rendering) so
/// authorization posture NEVER migrates across machines even onto an empty destination!
pub const CLAUDE_PROTECTED_AUTHORITY_KEYS: &[&str] = &[
    "permissions",
    "additionalDirectories",
    "defaultMode",
    "disableAllHooks",
    "allowManagedHooksOnly",
    "allowManagedPermissionRulesOnly",
    "allowManagedMcpServersOnly",
    "allowManagedPluginsOnly",
    "enableAllProjectMcpServers",
    "enabledMcpjsonServers",
    "disabledMcpjsonServers",
    "allowedMcpServers",
    "deniedMcpServers",
    "strictKnownMarketplaces",
    "extraKnownMarketplaces",
    "blockedMarketplaces",
    "bypassPermissions",
    "disableBypassPermissionsMode",
    "skipDangerousModePermissionPrompt",
    "autoMode",
    "disableAutoMode",
    "sandbox",
    "statusLine",
    "fileSuggestion",
    "allowedHttpHookUrls",
    "httpHookAllowedEnvVars",
    "apiKeyHelper",
    "awsAuthRefresh",
    "awsCredentialExport",
    "otelHeadersHelper",
    "forceLoginMethod",
    "forceLoginOrgUUID",
];

struct SecretRule {
    label: &'static str,
    re: Regex,
}

fn secret_rules() -> &'static [SecretRule] {
    static RULES: OnceLock<Vec<SecretRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let defs: [(&'static str, &'static str); 18] = [
            ("pem_private_key", r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
            ("anthropic_key", r"\bsk-ant-[A-Za-z0-9_\-]{16,}"),
            (
                "openai_key",
                r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}",
            ),
            (
                "github_token",
                r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}",
            ),
            ("github_pat", r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
            ("gitlab_token", r"\bglpat-[A-Za-z0-9_\-]{16,}"),
            ("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            ("slack_token", r"\bxox[baprs]-[A-Za-z0-9\-]{16,}"),
            ("stripe_key", r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"),
            ("neon_key", r"\bnapi_[A-Za-z0-9_\-]{16,}"),
            ("supabase_key", r"\bsbp_[A-Za-z0-9]{20,}"),
            ("google_api_key", r"\bAIza[0-9A-Za-z_\-]{30,}"),
            ("huggingface_token", r"\bhf_[A-Za-z0-9]{20,}"),
            ("npm_token", r"\bnpm_[A-Za-z0-9]{20,}"),
            (
                "jwt_token",
                r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
            ),
            ("bearer_header", r"(?i)\bBearer\s+[A-Za-z0-9_\-\.=+/]{16,}"),
            (
                "url_userinfo",
                r"(?i)[a-z][a-z0-9+\-.]*://[^/\s:@]+:[^/\s@]{4,}@[^\s]+",
            ),
            (
                "url_secret_query",
                r"(?i)[?&](?:api_key|apikey|token|access_token|secret|password|key)=[^&\s]{8,}",
            ),
        ];
        defs.into_iter()
            .map(|(label, pat)| SecretRule {
                label,
                re: Regex::new(pat).expect("valid static secret regex"),
            })
            .collect()
    })
}

fn secret_assignment_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(?:api_key|apikey|secret_key|access_token|auth_token|bearer_token|client_secret|password|passwd|private_key)\s*[:=]\s*["']?([A-Za-z0-9_\-\.=+/]{12,})["']?"#,
        )
        .expect("valid assignment regex")
    })
}

/// Independent residual secret inspector run on EVERY exported artifact (Core
/// prose, skills, sanitized Tier 2 configs, and Dry Masters).
/// Returns `Some(rule_label)` if any secret pattern is found (NEVER returns the
/// secret value itself!).
pub fn residual_secret_scan(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    for rule in secret_rules() {
        for m in rule.re.find_iter(&text) {
            let matched = m.as_str();
            if matched.contains("${CONSTANT_SECRET_")
                || matched.contains("{env:CONSTANT_SECRET_")
                || matched.contains("[REDACTED")
            {
                continue;
            }
            return Some(rule.label.to_string());
        }
    }
    for cap in secret_assignment_regex().captures_iter(&text) {
        if let Some(val) = cap.get(1) {
            let v = val.as_str();
            if !is_already_placeholder(v)
                && !v.starts_with("CONSTANT_SECRET_")
                && !v.starts_with("REDACTED")
                && !v.eq_ignore_ascii_case("changeme")
                && !v.eq_ignore_ascii_case("placeholder")
            {
                return Some("credential_assignment".to_string());
            }
        }
    }
    None
}

fn value_looks_like_secret(val: &str) -> bool {
    if is_already_placeholder(val) {
        return false;
    }
    residual_secret_scan(val.as_bytes()).is_some()
}

// ---------------------------------------------------------------------------
// Sanitization output structure
// ---------------------------------------------------------------------------

pub struct SanitizedArtifact {
    pub outcome: ArtifactOutcome,
    pub bytes: Option<Vec<u8>>,
    pub secret_refs: Vec<SecretRef>,
    pub notes: Vec<String>,
}

// ---------------------------------------------------------------------------
// 1. `.claude.json` — Strict Allowlist Reconstruction
// ---------------------------------------------------------------------------

/// Reconstruct `.claude.json` from ONLY allowlisted portable MCP fields:
/// - Top-level `mcpServers`
/// - `projects[<PathRef::Repo>].mcpServers` (for recognized Git repos only!)
///
/// Explicitly discards: `oauthAccount`, `userID`, `numStartups`, `tipsHistory`,
/// `history`, `cachedStatsigGates`, `hasTrustDialogAccepted`, `projects[*].hasTrustDialogAccepted`,
/// `projects[*].allowedTools`, telemetry, and all unknown keys.
pub fn sanitize_claude_global_json(
    artifact_id: &str,
    raw_bytes: &[u8],
    path_ctx: &SourcePathContext,
) -> Result<SanitizedArtifact> {
    let val = parse_json_value_no_duplicate_keys(raw_bytes)
        .context("failed to parse .claude.json (duplicate keys or invalid JSON)")?;
    let Some(root) = val.as_object() else {
        return Ok(SanitizedArtifact {
            outcome: ArtifactOutcome::UnsupportedFormat,
            bytes: None,
            secret_refs: Vec::new(),
            notes: vec!["top-level .claude.json is not a JSON object".to_string()],
        });
    };

    let mut out = Map::new();
    let mut secret_refs = Vec::new();
    let mut notes = Vec::new();
    let mut had_sanitization = false;

    if let Some(mcp_val) = root.get("mcpServers") {
        let Some(mcp_obj) = mcp_val.as_object() else {
            return Ok(SanitizedArtifact {
                outcome: ArtifactOutcome::UnsupportedFormat,
                bytes: None,
                secret_refs: Vec::new(),
                notes: vec![
                    "top-level `mcpServers` in .claude.json is not a JSON object".to_string(),
                ],
            });
        };
        for (srv_name, srv_cfg) in mcp_obj {
            if !is_semantically_valid_mcp_server(srv_cfg) {
                return Ok(SanitizedArtifact {
                    outcome: ArtifactOutcome::UnsupportedFormat,
                    bytes: None,
                    secret_refs: Vec::new(),
                    notes: vec![format!(
                        "malformed MCP server `{srv_name}` in .claude.json `/mcpServers` (P1-25)"
                    )],
                });
            }
        }
        let clean_mcp = sanitize_mcp_servers_map(
            artifact_id,
            "/mcpServers",
            mcp_obj,
            path_ctx,
            &mut secret_refs,
            &mut had_sanitization,
        );
        if !clean_mcp.is_empty() {
            out.insert("mcpServers".to_string(), Value::Object(clean_mcp));
        }
    }

    if let Some(projects_val) = root.get("projects") {
        let Some(projects_obj) = projects_val.as_object() else {
            return Ok(SanitizedArtifact {
                outcome: ArtifactOutcome::UnsupportedFormat,
                bytes: None,
                secret_refs: Vec::new(),
                notes: vec![
                    "top-level `projects` in .claude.json is not a JSON object".to_string(),
                ],
            });
        };
        let mut clean_projects = Vec::new();
        for (proj_path, proj_cfg) in projects_obj {
            let Some(proj_map) = proj_cfg.as_object() else {
                return Ok(SanitizedArtifact {
                    outcome: ArtifactOutcome::UnsupportedFormat,
                    bytes: None,
                    secret_refs: Vec::new(),
                    notes: vec![
                        "malformed non-object project entry in .claude.json `/projects`"
                            .to_string(),
                    ],
                });
            };
            let Some(mcp_raw) = proj_map.get("mcpServers") else {
                continue;
            };
            let Some(mcp_obj) = mcp_raw.as_object() else {
                return Ok(SanitizedArtifact {
                    outcome: ArtifactOutcome::UnsupportedFormat,
                    bytes: None,
                    secret_refs: Vec::new(),
                    notes: vec![
                        "malformed non-object `mcpServers` under project entry in .claude.json (P1-25)"
                            .to_string(),
                    ],
                });
            };
            if mcp_obj.is_empty() {
                continue;
            }
            for (srv_name, srv_cfg) in mcp_obj {
                if !is_semantically_valid_mcp_server(srv_cfg) {
                    return Ok(SanitizedArtifact {
                        outcome: ArtifactOutcome::UnsupportedFormat,
                        bytes: None,
                        secret_refs: Vec::new(),
                        notes: vec![format!(
                            "malformed project MCP server `{srv_name}` in .claude.json (P1-25)"
                        )],
                    });
                }
            }
            // Only keep project-scoped MCPs anchored cleanly via PathRef::Repo!
            let Some(pref) = path_ctx.classify_path(proj_path, false) else {
                continue;
            };
            let PathRef::Repo { repo_key, relative } = pref else {
                notes.push("skipped non-repo project MCP entry (unanchored path)".to_string());
                continue;
            };
            let ptr = format!("/projects/{repo_key}/mcpServers");
            let clean_mcp = sanitize_mcp_servers_map(
                artifact_id,
                &ptr,
                mcp_obj,
                path_ctx,
                &mut secret_refs,
                &mut had_sanitization,
            );
            if !clean_mcp.is_empty() {
                clean_projects.push(serde_json::json!({
                    "path_ref": PathRef::Repo { repo_key, relative },
                    "mcpServers": Value::Object(clean_mcp),
                }));
            }
        }
        if !clean_projects.is_empty() {
            out.insert(
                "projectMcpServers".to_string(),
                Value::Array(clean_projects),
            );
            had_sanitization = true;
        }
    }

    let portable = serde_json::json!({
        "schema": "constant-claude-global/v1",
        "mcpServers": out.get("mcpServers").cloned().unwrap_or_else(|| Value::Object(Map::new())),
        "projectMcpServers": out.get("projectMcpServers").cloned().unwrap_or_else(|| Value::Array(Vec::new())),
    });
    finalize_json_artifact(portable, secret_refs, notes, true, had_sanitization)
}

/// Validate that a JSON MCP server entry has a semantically valid transport shape (`P1-25`):
/// requires an object specifying EXCLUSIVELY a non-empty `command`/`cmd` (string or non-empty
/// string array) XOR a non-empty remote `url`/`serverUrl`/`httpUrl` string, plus well-typed
/// `args` and string/ref-valued `env` / `environment` / `headers` maps if present. Rejects `{}`,
/// dual-transport entries (`command` + `url`), and mistyped fields like `{"command": 123}` or
/// `{"env": {"K": 42}}`!
fn is_semantically_valid_mcp_server(srv: &Value) -> bool {
    let Some(obj) = srv.as_object() else {
        return false;
    };
    let is_str_or_pathref = |v: &Value| -> bool {
        match v {
            Value::String(s) => !s.trim().is_empty(),
            Value::Object(m) => m.contains_key("$constant_path"),
            _ => false,
        }
    };
    let is_map_val_valid = |v: &Value| -> bool {
        match v {
            Value::String(_) => true,
            Value::Object(m) => {
                m.contains_key("$constant_secret") || m.contains_key("$constant_path")
            }
            _ => false,
        }
    };
    let mut cmd_count = 0usize;
    for cmd_key in ["command", "cmd"] {
        if let Some(cv) = obj.get(cmd_key) {
            let valid_cmd = match cv {
                Value::String(s) => !s.trim().is_empty(),
                Value::Object(m) => m.contains_key("$constant_path"),
                Value::Array(arr) => !arr.is_empty() && arr.iter().all(is_str_or_pathref),
                _ => false,
            };
            if !valid_cmd {
                return false;
            }
            cmd_count += 1;
        }
    }
    let mut url_count = 0usize;
    for url_key in ["url", "serverUrl", "httpUrl"] {
        if let Some(uv) = obj.get(url_key) {
            if uv.as_str().is_none_or(|s| s.trim().is_empty()) {
                return false;
            }
            url_count += 1;
        }
    }
    // Enforce transport exclusivity: exactly ONE transport kind (`command`/`cmd` XOR `url`).
    if (cmd_count > 0) == (url_count > 0) || cmd_count > 1 || url_count > 1 {
        return false;
    }
    if let Some(args) = obj.get("args") {
        let Some(arr) = args.as_array() else {
            return false;
        };
        if !arr.iter().all(is_str_or_pathref) {
            return false;
        }
    }
    for map_key in ["env", "environment", "headers"] {
        if let Some(mv) = obj.get(map_key) {
            let Some(m) = mv.as_object() else {
                return false;
            };
            if !m.values().all(is_map_val_valid) {
                return false;
            }
        }
    }
    true
}

/// Validate a Codex TOML `[mcp_servers.<name>]` entry (`P1-25`): requires table-like structure,
/// transport exclusivity (`command` XOR `url`), string-array `args`, string-valued `env` /
/// `http_headers` / `env_http_headers`, and boolean `enabled` when present.
fn validate_toml_mcp_servers_item(mcps_item: &Item, label: &str) -> Option<String> {
    let check_entry = |name: &str, tbl: &dyn toml_edit::TableLike| -> Option<String> {
        let mut has_cmd = false;
        if let Some(cmd_it) = tbl.get("command") {
            let ok = cmd_it.as_str().is_some_and(|s| !s.trim().is_empty());
            if !ok {
                return Some(format!(
                    "malformed non-string or empty `command` in Codex mcp_servers.{name} ({label})"
                ));
            }
            has_cmd = true;
        }
        let mut has_url = false;
        if let Some(url_it) = tbl.get("url") {
            let ok = url_it.as_str().is_some_and(|s| !s.trim().is_empty());
            if !ok {
                return Some(format!(
                    "malformed non-string or empty `url` in Codex mcp_servers.{name} ({label})"
                ));
            }
            has_url = true;
        }
        if has_cmd == has_url {
            return Some(format!(
                "invalid transport in Codex mcp_servers.{name} ({label}): must specify exclusively `command` XOR `url` (P1-25)"
            ));
        }
        if let Some(args_it) = tbl.get("args") {
            let Some(arr) = args_it.as_array() else {
                return Some(format!(
                    "malformed non-array `args` in Codex mcp_servers.{name} ({label})"
                ));
            };
            if !arr.iter().all(|v| v.as_str().is_some()) {
                return Some(format!(
                    "malformed non-string element in `args` of Codex mcp_servers.{name} ({label})"
                ));
            }
        }
        for map_key in ["env", "http_headers", "env_http_headers"] {
            if let Some(m_it) = tbl.get(map_key) {
                let Some(mt) = m_it.as_table_like() else {
                    return Some(format!(
                        "malformed non-table `{map_key}` in Codex mcp_servers.{name} ({label})"
                    ));
                };
                for (ek, ev) in mt.iter() {
                    if ev.as_str().is_none() {
                        return Some(format!(
                            "malformed non-string `{map_key}.{ek}` in Codex mcp_servers.{name} ({label})"
                        ));
                    }
                }
            }
        }
        if let Some(en_it) = tbl.get("enabled")
            && en_it.as_bool().is_none()
        {
            return Some(format!(
                "malformed non-boolean `enabled` in Codex mcp_servers.{name} ({label})"
            ));
        }
        None
    };

    let Some(mcps_tbl) = mcps_item.as_table_like() else {
        return Some(format!(
            "malformed non-table `mcp_servers` container in {label} (P1-25)"
        ));
    };
    for (srv_name, srv_item) in mcps_tbl.iter() {
        let Some(srv_tbl) = srv_item.as_table_like() else {
            return Some(format!(
                "malformed non-table entry `mcp_servers.{srv_name}` in {label} (P1-25)"
            ));
        };
        if let Some(err) = check_entry(srv_name, srv_tbl) {
            return Some(err);
        }
    }
    None
}

fn validate_sender_mcp_containers(root: &Map<String, Value>, label: &str) -> Option<String> {
    for key in ["mcpServers", "mcp"] {
        if let Some(raw) = root.get(key) {
            let Some(obj) = raw.as_object() else {
                return Some(format!(
                    "malformed non-object `{key}` container in {label} (P1-25)"
                ));
            };
            for (srv_name, srv_cfg) in obj {
                if !is_semantically_valid_mcp_server(srv_cfg) {
                    return Some(format!(
                        "malformed MCP server `{srv_name}` under `{key}` in {label} (P1-25)"
                    ));
                }
            }
        }
    }
    None
}

fn sanitize_mcp_servers_map(
    artifact_id: &str,
    base_ptr: &str,
    servers: &Map<String, Value>,
    path_ctx: &SourcePathContext,
    secret_refs: &mut Vec<SecretRef>,
    sanitized: &mut bool,
) -> Map<String, Value> {
    let mut out = Map::new();
    for (name, cfg) in servers {
        let ptr = format!("{base_ptr}/{name}");
        let clean = sanitize_json_value_recursive(
            artifact_id,
            &ptr,
            name,
            cfg,
            path_ctx,
            secret_refs,
            sanitized,
        );
        out.insert(name.clone(), clean);
    }
    out
}

// ---------------------------------------------------------------------------
// 2. Claude / Gemini / OpenCode JSON Configs & Constant Policy
// ---------------------------------------------------------------------------

/// Sanitize a runtime JSON config (`~/.claude/settings.json`, repo `.claude/settings.local.json`,
/// `~/.gemini/settings.json`, `~/.config/opencode/opencode.json`) with duplicate-key rejection,
/// typed `SecretRef` replacement, typed `PathRef` conversion, and independent residual check.
pub fn sanitize_runtime_json(
    artifact_id: &str,
    raw_bytes: &[u8],
    path_ctx: &SourcePathContext,
    strip_keys: &[&str],
) -> Result<SanitizedArtifact> {
    let val = parse_json_value_no_duplicate_keys(raw_bytes)
        .with_context(|| format!("failed to parse JSON config for `{artifact_id}`"))?;
    let Some(root) = val.as_object() else {
        return Ok(SanitizedArtifact {
            outcome: ArtifactOutcome::UnsupportedFormat,
            bytes: None,
            secret_refs: Vec::new(),
            notes: vec!["root config is not a JSON object".to_string()],
        });
    };
    if let Some(err_note) = validate_sender_mcp_containers(root, artifact_id) {
        return Ok(SanitizedArtifact {
            outcome: ArtifactOutcome::UnsupportedFormat,
            bytes: None,
            secret_refs: Vec::new(),
            notes: vec![err_note],
        });
    }

    let mut clean_root = Map::new();
    let mut secret_refs = Vec::new();
    let mut notes = Vec::new();
    let mut sanitized = false;

    for (k, v) in root {
        if strip_keys.contains(&k.as_str()) {
            sanitized = true;
            notes.push(format!("stripped machine-local/trust key `{k}`"));
            continue;
        }
        let ptr = format!("/{k}");
        let cv = sanitize_json_value_recursive(
            artifact_id,
            &ptr,
            k,
            v,
            path_ctx,
            &mut secret_refs,
            &mut sanitized,
        );
        clean_root.insert(k.clone(), cv);
    }

    finalize_json_artifact(
        Value::Object(clean_root),
        secret_refs,
        notes,
        false,
        sanitized,
    )
}

/// Allowlist-based sanitizer for Claude `settings.json` and `.claude/settings.local.json` (`P0-05`):
/// retains ONLY top-level keys in [`CLAUDE_PORTABLE_SETTINGS_ALLOWLIST_V1`], strips any nested
/// protected authority keys, and applies full secret/path sanitization.
pub fn sanitize_claude_settings_json(
    artifact_id: &str,
    raw_bytes: &[u8],
    path_ctx: &SourcePathContext,
) -> Result<SanitizedArtifact> {
    let val = parse_json_value_no_duplicate_keys(raw_bytes)
        .with_context(|| format!("failed to parse JSON config for `{artifact_id}`"))?;
    let Some(root) = val.as_object() else {
        return Ok(SanitizedArtifact {
            outcome: ArtifactOutcome::UnsupportedFormat,
            bytes: None,
            secret_refs: Vec::new(),
            notes: vec!["root config is not a JSON object".to_string()],
        });
    };
    if let Some(err_note) = validate_sender_mcp_containers(root, artifact_id) {
        return Ok(SanitizedArtifact {
            outcome: ArtifactOutcome::UnsupportedFormat,
            bytes: None,
            secret_refs: Vec::new(),
            notes: vec![err_note],
        });
    }

    let mut clean_root = Map::new();
    let mut secret_refs = Vec::new();
    let mut notes = Vec::new();
    let mut sanitized = false;

    for (k, v) in root {
        if !CLAUDE_PORTABLE_SETTINGS_ALLOWLIST_V1.contains(&k.as_str())
            || CLAUDE_PROTECTED_AUTHORITY_KEYS.contains(&k.as_str())
        {
            sanitized = true;
            notes.push(format!(
                "stripped destination-owned/non-allowlisted Claude setting `{k}`"
            ));
            continue;
        }
        let ptr = format!("/{k}");
        let mut cv = sanitize_json_value_recursive(
            artifact_id,
            &ptr,
            k,
            v,
            path_ctx,
            &mut secret_refs,
            &mut sanitized,
        );
        strip_json_keys_recursive(&mut cv, CLAUDE_PROTECTED_AUTHORITY_KEYS);
        clean_root.insert(k.clone(), cv);
    }

    finalize_json_artifact(
        Value::Object(clean_root),
        secret_refs,
        notes,
        false,
        sanitized,
    )
}

/// Sanitize Constant's own `~/.constant/policy.json` by deserializing directly
/// against the real [`crate::hook::HookPolicy`] schema (P0-05) with duplicate-key
/// rejection and independent residual secret scanning.
pub fn sanitize_constant_policy_json(
    _artifact_id: &str,
    raw_bytes: &[u8],
    _path_ctx: &SourcePathContext,
) -> Result<SanitizedArtifact> {
    let policy: crate::hook::HookPolicy =
        crate::brain::archive::parse_json_no_duplicate_keys(raw_bytes)
            .context("failed to parse ~/.constant/policy.json against HookPolicy schema")?;
    let val = serde_json::to_value(&policy)?;
    finalize_json_artifact(val, Vec::new(), Vec::new(), false, false)
}

/// Quote-aware, span-preserving shell tokenizer for scrubbing inline credentials inside
/// scalar command strings without corrupting quoted whitespace or leaking residual fragments
/// from quoted multi-word secrets (e.g. `--api-key "secret with spaces"`,
/// `--token='bearer a b'`, `API_KEY="my secret"` — P0-04 & P2-05).
fn tokenize_shell_spans(raw: &str) -> Vec<(usize, usize, String)> {
    let bytes = raw.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        let mut unquoted = String::new();
        let mut quote: Option<u8> = None;
        while i < bytes.len() {
            let b = bytes[i];
            match quote {
                None => {
                    if b.is_ascii_whitespace() {
                        break;
                    } else if b == b'\'' || b == b'"' {
                        quote = Some(b);
                        i += 1;
                    } else if b == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                        let ch = raw[i..].chars().next().unwrap();
                        unquoted.push(ch);
                        i += ch.len_utf8();
                    } else {
                        let ch = raw[i..].chars().next().unwrap();
                        unquoted.push(ch);
                        i += ch.len_utf8();
                    }
                }
                Some(q) => {
                    if b == q {
                        quote = None;
                        i += 1;
                    } else if q == b'"' && b == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                        let ch = raw[i..].chars().next().unwrap();
                        unquoted.push(ch);
                        i += ch.len_utf8();
                    } else {
                        let ch = raw[i..].chars().next().unwrap();
                        unquoted.push(ch);
                        i += ch.len_utf8();
                    }
                }
            }
        }
        out.push((start, i, unquoted));
    }
    out
}

/// Scrub secrets inside a scalar command string that embeds CLI flags/args
/// (preserving original quoting/whitespace on untouched tokens while scrubbing whole
/// quoted or unquoted credential values — P0-04, P0-09, & P2-05).
fn scrub_scalar_command_string(
    artifact_id: &str,
    ptr: &str,
    raw: &str,
    secret_refs: &mut Vec<SecretRef>,
    sanitized: &mut bool,
) -> String {
    let tokens = tokenize_shell_spans(raw);
    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    let mut next_is_secret = false;

    for (idx, (start, end, unq)) in tokens.iter().enumerate() {
        let tok_ptr = format!("{ptr}/cmd_tok/{idx}");
        if next_is_secret {
            next_is_secret = false;
            if !is_already_placeholder(unq) {
                let slot_id = make_secret_slot_id(artifact_id, &tok_ptr);
                secret_refs.push(SecretRef {
                    slot_id: slot_id.clone(),
                    artifact_id: artifact_id.to_string(),
                    field_pointer: tok_ptr,
                    expected_type: "command_arg".to_string(),
                    resolution_method: "manual_reauth".to_string(),
                });
                *sanitized = true;
                replacements.push((*start, *end, secret_placeholder(&slot_id)));
                continue;
            }
        }
        if let Some((lhs, rhs)) = unq.split_once('=') {
            let lhs_is_secret = is_secret_flag_name(lhs) || is_secret_key_name(lhs);
            if lhs_is_secret && !rhs.is_empty() && !is_already_placeholder(rhs) {
                let slot_id = make_secret_slot_id(artifact_id, &tok_ptr);
                secret_refs.push(SecretRef {
                    slot_id: slot_id.clone(),
                    artifact_id: artifact_id.to_string(),
                    field_pointer: tok_ptr,
                    expected_type: "command_arg_kv".to_string(),
                    resolution_method: "manual_reauth".to_string(),
                });
                *sanitized = true;
                replacements.push((
                    *start,
                    *end,
                    format!("{lhs}={}", secret_placeholder(&slot_id)),
                ));
                continue;
            }
        }
        if is_secret_flag_name(unq) || unq.eq_ignore_ascii_case("bearer") {
            next_is_secret = true;
            continue;
        }
        if !is_already_placeholder(unq) && value_looks_like_secret(unq) {
            let slot_id = make_secret_slot_id(artifact_id, &tok_ptr);
            secret_refs.push(SecretRef {
                slot_id: slot_id.clone(),
                artifact_id: artifact_id.to_string(),
                field_pointer: tok_ptr,
                expected_type: "command_arg".to_string(),
                resolution_method: "manual_reauth".to_string(),
            });
            *sanitized = true;
            replacements.push((*start, *end, secret_placeholder(&slot_id)));
        }
    }

    if replacements.is_empty() {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut cursor = 0usize;
    for (start, end, repl) in replacements {
        out.push_str(&raw[cursor..start]);
        out.push_str(&repl);
        cursor = end;
    }
    out.push_str(&raw[cursor..]);
    out
}

/// Merge a portable `HookPolicy` onto Machine B's effective local `HookPolicy`
/// (starting from `HookPolicy::default()` on fresh installations!) without EVER
/// weakening destination security authority (P0-05).
pub fn render_constant_policy_patch(
    portable_bytes: &[u8],
    existing_local: Option<&[u8]>,
) -> Result<RenderedWiringOutput> {
    let incoming: crate::hook::HookPolicy =
        crate::brain::archive::parse_json_no_duplicate_keys(portable_bytes)
            .context("portable HookPolicy failed schema validation")?;
    let (local, is_fresh) = match existing_local {
        Some(raw) if !raw.is_empty() => (
            crate::brain::archive::parse_json_no_duplicate_keys::<crate::hook::HookPolicy>(raw)
                .context("destination HookPolicy failed schema validation")?,
            false,
        ),
        _ => (crate::hook::HookPolicy::default(), true),
    };
    let mut protect_paths = local.protect_paths.clone();
    for p in &incoming.protect_paths {
        if !protect_paths.contains(p) {
            protect_paths.push(p.clone());
        }
    }
    let clamped_doom = local
        .doom_loop_threshold
        .min(incoming.doom_loop_threshold)
        .clamp(2, 16);
    let merged_anchor = match (local.anchor_every, incoming.anchor_every) {
        (0, inc) => inc,
        (loc, 0) => loc,
        (loc, inc) => loc.min(inc),
    };
    let merged = crate::hook::HookPolicy {
        schema: local.schema,
        compaction_shield: local.compaction_shield || incoming.compaction_shield,
        compaction_budget_chars: incoming.compaction_budget_chars.clamp(500, 4000),
        protect_tests: local.protect_tests || incoming.protect_tests,
        protect_paths,
        // Never silently inherit or expand path exemptions from another machine!
        allow_paths: if is_fresh {
            Vec::new()
        } else {
            local.allow_paths
        },
        doom_loop_breaker: local.doom_loop_breaker || incoming.doom_loop_breaker,
        // Monotonic minimum clamped <= 16 (ring buffer cap in `hook.rs`), starting from
        // `HookPolicy::default()` on fresh destinations so an archive can NEVER weaken defaults (P0-05)!
        doom_loop_threshold: clamped_doom,
        anchor_every: merged_anchor,
        frenzy_threshold: local.frenzy_threshold.min(incoming.frenzy_threshold),
        somatic_whispers: local.somatic_whispers || incoming.somatic_whispers,
        // Telemetry & automatic escalation stay strictly machine-local!
        observe: if is_fresh {
            crate::hook::observe::Mode::Off
        } else {
            local.observe
        },
        whisper_budget_chars: incoming.whisper_budget_chars.clamp(100, 600),
        auto_sever: if is_fresh {
            false
        } else {
            local.auto_sever && incoming.auto_sever
        },
        max_auto_escalations: if is_fresh {
            0
        } else {
            local
                .max_auto_escalations
                .min(incoming.max_auto_escalations)
        },
        rival_hint: local.rival_hint.or(incoming.rival_hint),
        global_protect_tests: local.global_protect_tests,
        global_protect_paths: local.global_protect_paths,
        global_allow_paths: local.global_allow_paths,
    };
    Ok(RenderedWiringOutput {
        bytes: serde_json::to_vec_pretty(&merged)?,
        unresolved_secrets: Vec::new(),
        unresolved_paths: Vec::new(),
        disabled_servers: Vec::new(),
        conflicting_keys: Vec::new(),
        resolved_executables: Vec::new(),
    })
}

fn sanitize_json_value_recursive(
    artifact_id: &str,
    ptr: &str,
    key_hint: &str,
    val: &Value,
    path_ctx: &SourcePathContext,
    secret_refs: &mut Vec<SecretRef>,
    sanitized: &mut bool,
) -> Value {
    match val {
        Value::String(s) => {
            // 1. Secret key name or secret value pattern?
            let force_secret = is_secret_key_name(key_hint) && !s.trim().is_empty();
            if !is_already_placeholder(s) && (force_secret || value_looks_like_secret(s)) {
                let slot_id = make_secret_slot_id(artifact_id, ptr);
                secret_refs.push(SecretRef {
                    slot_id: slot_id.clone(),
                    artifact_id: artifact_id.to_string(),
                    field_pointer: ptr.to_string(),
                    expected_type: "string".to_string(),
                    resolution_method: resolution_method_for_artifact(artifact_id, key_hint),
                });
                *sanitized = true;
                return Value::String(secret_placeholder(&slot_id));
            }
            // 2. Scalar command string with embedded arguments -> scrub inline secret flags (P0-04 & P0-09)!
            let is_exec_field = matches!(key_hint, "command" | "cmd" | "executable" | "bin");
            if is_exec_field && s.contains(char::is_whitespace) {
                let scrubbed =
                    scrub_scalar_command_string(artifact_id, ptr, s, secret_refs, sanitized);
                return Value::String(scrubbed);
            }
            // 3. Typed PathRef conversion for path-bearing keys or explicit home/runtime paths.
            let is_path_field = is_exec_field
                || matches!(
                    key_hint,
                    "cwd" | "dir" | "directory" | "path" | "autoMemoryDirectory" | "script"
                )
                || s.starts_with('/')
                || s.starts_with("~/");
            if is_path_field
                && !s.contains(char::is_whitespace)
                && let Some(pref) = path_ctx.classify_path(s, is_exec_field)
            {
                *sanitized = true;
                let mut wrapper = Map::new();
                wrapper.insert(
                    PATH_REF_TAG.to_string(),
                    serde_json::to_value(pref).unwrap_or(Value::Null),
                );
                return Value::Object(wrapper);
            }
            Value::String(s.clone())
        }
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            let mut next_is_secret = false;
            let is_command_array = matches!(key_hint, "command" | "cmd");
            for (idx, item) in arr.iter().enumerate() {
                let elem_ptr = format!("{ptr}/{idx}");
                // OpenCode local MCP `"command": [executable, arg1, arg2, ...]` (P1-28):
                // ONLY element 0 is an executable; elements 1.. are CLI arguments!
                let elem_key_hint = if is_command_array {
                    if idx == 0 { "executable" } else { "args" }
                } else {
                    key_hint
                };
                if (!is_command_array || idx > 0)
                    && let Value::String(s) = item
                {
                    if next_is_secret {
                        next_is_secret = false;
                        if !is_already_placeholder(s) {
                            let slot_id = make_secret_slot_id(artifact_id, &elem_ptr);
                            secret_refs.push(SecretRef {
                                slot_id: slot_id.clone(),
                                artifact_id: artifact_id.to_string(),
                                field_pointer: elem_ptr,
                                expected_type: "cli_arg".to_string(),
                                resolution_method: "manual_reauth".to_string(),
                            });
                            *sanitized = true;
                            out.push(Value::String(secret_placeholder(&slot_id)));
                            continue;
                        }
                    }
                    if let Some((flag, rhs)) = s.split_once('=')
                        && is_secret_flag_name(flag)
                        && !is_already_placeholder(rhs)
                    {
                        let slot_id = make_secret_slot_id(artifact_id, &elem_ptr);
                        secret_refs.push(SecretRef {
                            slot_id: slot_id.clone(),
                            artifact_id: artifact_id.to_string(),
                            field_pointer: elem_ptr,
                            expected_type: "cli_arg_kv".to_string(),
                            resolution_method: "manual_reauth".to_string(),
                        });
                        *sanitized = true;
                        out.push(Value::String(format!(
                            "{flag}={}",
                            secret_placeholder(&slot_id)
                        )));
                        continue;
                    }
                    if is_secret_flag_name(s) {
                        next_is_secret = true;
                        out.push(Value::String(s.clone()));
                        continue;
                    }
                }
                out.push(sanitize_json_value_recursive(
                    artifact_id,
                    &elem_ptr,
                    elem_key_hint,
                    item,
                    path_ctx,
                    secret_refs,
                    sanitized,
                ));
            }
            Value::Array(out)
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                // Skip machine-local workspace trust keys inside nested objects,
                // strip nested OpenCode `permission`/`permissions` authority rules,
                // AND strip Claude settings authority/hook-disabling keys (`disableAllHooks`,
                // `permissions`, `allowManagedHooksOnly`, etc. — P0-05!).
                if matches!(
                    k.as_str(),
                    "hasTrustDialogAccepted" | "trustDialogAccepted" | "oauthAccount" | "userID"
                ) || (artifact_id.contains("opencode")
                    && matches!(k.as_str(), "permission" | "permissions"))
                    || (artifact_id.contains("claude")
                        && CLAUDE_PROTECTED_AUTHORITY_KEYS.contains(&k.as_str()))
                {
                    *sanitized = true;
                    continue;
                }
                let child_ptr = format!("{ptr}/{k}");
                out.insert(
                    k.clone(),
                    sanitize_json_value_recursive(
                        artifact_id,
                        &child_ptr,
                        k,
                        v,
                        path_ctx,
                        secret_refs,
                        sanitized,
                    ),
                );
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn resolution_method_for_artifact(artifact_id: &str, key_hint: &str) -> String {
    if artifact_id.contains("codex") {
        if key_hint.to_ascii_lowercase().contains("authorization") {
            "codex_bearer_token_env_var".to_string()
        } else {
            "codex_env_http_headers".to_string()
        }
    } else if artifact_id.contains("opencode") {
        "opencode_env_syntax".to_string()
    } else {
        "manual_reauth_env".to_string()
    }
}

fn finalize_json_artifact(
    val: Value,
    secret_refs: Vec<SecretRef>,
    mut notes: Vec<String>,
    force_sanitized: bool,
    had_sanitization: bool,
) -> Result<SanitizedArtifact> {
    let bytes = serde_json::to_vec_pretty(&val)?;
    // Serialize & reparse verification + independent residual secret check!
    parse_json_value_no_duplicate_keys(&bytes)
        .context("internal error: sanitized JSON failed reparse verification")?;
    if let Some(rule) = residual_secret_scan(&bytes) {
        notes.push(format!(
            "rejected by independent residual secret check ({rule})"
        ));
        return Ok(SanitizedArtifact {
            outcome: ArtifactOutcome::RejectedSecret,
            bytes: None,
            secret_refs,
            notes,
        });
    }
    let outcome = if force_sanitized || had_sanitization || !secret_refs.is_empty() {
        ArtifactOutcome::Sanitized
    } else {
        ArtifactOutcome::Included
    };
    Ok(SanitizedArtifact {
        outcome,
        bytes: Some(bytes),
        secret_refs,
        notes,
    })
}

// ---------------------------------------------------------------------------
// 3. Codex `config.toml` — Structural `toml_edit` Sanitizer & Comment Stripper
// ---------------------------------------------------------------------------

/// Parse Codex `config.toml` with `toml_edit::DocumentMut`:
/// - Strips ALL source comments (preventing comment-borne credential leaks!)
/// - Strips local execution policy & project trust (`approval_policy`, `sandbox_mode`,
///   `sandbox_workspace_write`, `projects.*.trust_level`)
/// - Replaces secret fields/headers/tokens/URLs with deterministic `SecretRef`s
/// - Converts structured paths (`command`, `cwd`, `args`) into `PathRef` JSON strings
/// - Re-serializes, re-parses with `toml_edit`, and runs independent residual secret check!
pub fn sanitize_codex_config_toml(
    artifact_id: &str,
    raw_bytes: &[u8],
    path_ctx: &SourcePathContext,
) -> Result<SanitizedArtifact> {
    let text = match std::str::from_utf8(raw_bytes) {
        Ok(s) => s,
        Err(_) => {
            return Ok(SanitizedArtifact {
                outcome: ArtifactOutcome::UnsupportedFormat,
                bytes: None,
                secret_refs: Vec::new(),
                notes: vec!["config.toml is not valid UTF-8".to_string()],
            });
        }
    };
    let mut doc: DocumentMut = match text.parse() {
        Ok(d) => d,
        Err(_) => {
            // Never propagate raw `toml_edit::TomlError` (it prints offending source lines
            // which may contain inline secrets — P0-04!).
            return Ok(SanitizedArtifact {
                outcome: ArtifactOutcome::UnsupportedFormat,
                bytes: None,
                secret_refs: Vec::new(),
                notes: vec![
                    "invalid TOML syntax (parser snippet redacted to prevent credential disclosure)"
                        .to_string(),
                ],
            });
        }
    };

    let mut secret_refs = Vec::new();
    let mut notes = Vec::new();
    let mut sanitized = false;

    // Strip machine-local execution policy, Codex 0.177.3 permission profiles, approval
    // routing (`approvals_reviewer`), legacy singular `profile` selector (rejected by Codex 0.177.3),
    // & project trust (P0-05 & P1-20).
    for key in [
        "approval_policy",
        "approvals_reviewer",
        "sandbox_mode",
        "sandbox_workspace_write",
        "default_permissions",
        "permissions",
        "profile",
        "profiles",
        "sandbox_permissions",
        "projects",
    ] {
        if doc.remove(key).is_some() {
            sanitized = true;
            notes.push(format!("stripped local Codex policy/trust `{key}`"));
        }
    }

    // Validate Codex TOML `[mcp_servers.*]` transport exclusivity & typed maps on sender (`P1-25`).
    if let Some(mcps_item) = doc.get("mcp_servers")
        && let Some(err) = validate_toml_mcp_servers_item(mcps_item, "config.toml")
    {
        return Ok(SanitizedArtifact {
            outcome: ArtifactOutcome::UnsupportedFormat,
            bytes: None,
            secret_refs: Vec::new(),
            notes: vec![err],
        });
    }

    // Strip ALL document-level leading & trailing comments and sanitize recursively (P0-04).
    doc.decor_mut().clear();
    doc.set_trailing("");
    sanitize_toml_table(
        artifact_id,
        "",
        doc.as_table_mut(),
        path_ctx,
        &mut secret_refs,
        &mut sanitized,
    );

    let out_str = doc.to_string();
    // Ensure zero comment lines survive serialization!
    if out_str.lines().any(|l| l.trim_start().starts_with('#')) {
        notes.push("rejected: residual TOML comment detected after sanitization".to_string());
        return Ok(SanitizedArtifact {
            outcome: ArtifactOutcome::RejectedSecret,
            bytes: None,
            secret_refs,
            notes,
        });
    }
    // Reparse verification with `toml_edit`!
    let _reparsed: DocumentMut = out_str
        .parse()
        .context("internal error: sanitized config.toml failed toml_edit reparse")?;

    let out_bytes = out_str.into_bytes();
    if let Some(rule) = residual_secret_scan(&out_bytes) {
        notes.push(format!(
            "rejected by independent residual secret check ({rule})"
        ));
        return Ok(SanitizedArtifact {
            outcome: ArtifactOutcome::RejectedSecret,
            bytes: None,
            secret_refs,
            notes,
        });
    }

    Ok(SanitizedArtifact {
        outcome: if sanitized || !secret_refs.is_empty() {
            ArtifactOutcome::Sanitized
        } else {
            ArtifactOutcome::Included
        },
        bytes: Some(out_bytes),
        secret_refs,
        notes,
    })
}

fn sanitize_toml_table(
    artifact_id: &str,
    prefix: &str,
    table: &mut Table,
    path_ctx: &SourcePathContext,
    secret_refs: &mut Vec<SecretRef>,
    sanitized: &mut bool,
) {
    table.decor_mut().clear();
    let keys: Vec<String> = table.iter().map(|(k, _)| k.to_string()).collect();
    for key in keys {
        // Clear key decor comments too.
        if let Some(mut km) = table.key_mut(&key) {
            km.leaf_decor_mut().clear();
            km.dotted_decor_mut().clear();
        }
        let ptr = if prefix.is_empty() {
            format!("/{key}")
        } else {
            format!("{prefix}/{key}")
        };
        if let Some(item) = table.get_mut(&key) {
            sanitize_toml_item(
                artifact_id,
                &ptr,
                &key,
                item,
                path_ctx,
                secret_refs,
                sanitized,
            );
        }
    }
}

fn sanitize_toml_item(
    artifact_id: &str,
    ptr: &str,
    key_hint: &str,
    item: &mut Item,
    path_ctx: &SourcePathContext,
    secret_refs: &mut Vec<SecretRef>,
    sanitized: &mut bool,
) {
    match item {
        Item::Table(t) => {
            sanitize_toml_table(artifact_id, ptr, t, path_ctx, secret_refs, sanitized);
        }
        Item::ArrayOfTables(arr) => {
            for (idx, t) in arr.iter_mut().enumerate() {
                sanitize_toml_table(
                    artifact_id,
                    &format!("{ptr}/{idx}"),
                    t,
                    path_ctx,
                    secret_refs,
                    sanitized,
                );
            }
        }
        Item::Value(v) => {
            sanitize_toml_value(
                artifact_id,
                ptr,
                key_hint,
                v,
                path_ctx,
                secret_refs,
                sanitized,
            );
        }
        Item::None => {}
    }
}

fn sanitize_toml_value(
    artifact_id: &str,
    ptr: &str,
    key_hint: &str,
    val: &mut TomlValue,
    path_ctx: &SourcePathContext,
    secret_refs: &mut Vec<SecretRef>,
    sanitized: &mut bool,
) {
    val.decor_mut().clear();
    match val {
        TomlValue::String(fs) => {
            let s = fs.value().clone();
            let force_secret = is_secret_key_name(key_hint) && !s.trim().is_empty();
            if !is_already_placeholder(&s) && (force_secret || value_looks_like_secret(&s)) {
                let slot_id = make_secret_slot_id(artifact_id, ptr);
                secret_refs.push(SecretRef {
                    slot_id: slot_id.clone(),
                    artifact_id: artifact_id.to_string(),
                    field_pointer: ptr.to_string(),
                    expected_type: "toml_string".to_string(),
                    resolution_method: resolution_method_for_artifact(artifact_id, key_hint),
                });
                *val = TomlValue::from(secret_placeholder(&slot_id));
                val.decor_mut().clear();
                *sanitized = true;
                return;
            }
            let is_exec = matches!(key_hint, "command" | "cmd" | "executable");
            if is_exec && s.contains(char::is_whitespace) {
                let scrubbed =
                    scrub_scalar_command_string(artifact_id, ptr, &s, secret_refs, sanitized);
                *val = TomlValue::from(scrubbed);
                val.decor_mut().clear();
                return;
            }
            if (is_exec
                || matches!(key_hint, "cwd" | "path")
                || s.starts_with('/')
                || s.starts_with("~/"))
                && !s.contains(char::is_whitespace)
                && let Some(pref) = path_ctx.classify_path(&s, is_exec)
            {
                let encoded = serde_json::to_string(&serde_json::json!({ PATH_REF_TAG: pref }))
                    .unwrap_or_default();
                *val = TomlValue::from(encoded);
                val.decor_mut().clear();
                *sanitized = true;
            }
        }
        TomlValue::Array(arr) => {
            arr.set_trailing("");
            let mut next_is_secret = false;
            for (idx, elem) in arr.iter_mut().enumerate() {
                let elem_ptr = format!("{ptr}/{idx}");
                elem.decor_mut().clear();
                if let TomlValue::String(fs) = elem {
                    let s = fs.value().clone();
                    if next_is_secret {
                        next_is_secret = false;
                        if !is_already_placeholder(&s) {
                            let slot_id = make_secret_slot_id(artifact_id, &elem_ptr);
                            secret_refs.push(SecretRef {
                                slot_id: slot_id.clone(),
                                artifact_id: artifact_id.to_string(),
                                field_pointer: elem_ptr,
                                expected_type: "toml_cli_arg".to_string(),
                                resolution_method: "codex_env_http_headers".to_string(),
                            });
                            *elem = TomlValue::from(secret_placeholder(&slot_id));
                            elem.decor_mut().clear();
                            *sanitized = true;
                            continue;
                        }
                    }
                    // Handle combined `--flag=value` CLI arguments in TOML arrays BEFORE standalone flags (P0-04)!
                    if let Some((flag, rhs)) = s.split_once('=')
                        && is_secret_flag_name(flag)
                        && !is_already_placeholder(rhs)
                    {
                        let slot_id = make_secret_slot_id(artifact_id, &elem_ptr);
                        secret_refs.push(SecretRef {
                            slot_id: slot_id.clone(),
                            artifact_id: artifact_id.to_string(),
                            field_pointer: elem_ptr,
                            expected_type: "toml_cli_arg_kv".to_string(),
                            resolution_method: "codex_env_http_headers".to_string(),
                        });
                        *elem = TomlValue::from(format!("{flag}={}", secret_placeholder(&slot_id)));
                        elem.decor_mut().clear();
                        *sanitized = true;
                        continue;
                    }
                    if is_secret_flag_name(&s) {
                        next_is_secret = true;
                        continue;
                    }
                }
                sanitize_toml_value(
                    artifact_id,
                    &elem_ptr,
                    key_hint,
                    elem,
                    path_ctx,
                    secret_refs,
                    sanitized,
                );
            }
        }
        TomlValue::InlineTable(it) => {
            it.decor_mut().clear();
            let keys: Vec<String> = it.iter().map(|(k, _)| k.to_string()).collect();
            for k in keys {
                if let Some(mut km) = it.key_mut(&k) {
                    km.leaf_decor_mut().clear();
                    km.dotted_decor_mut().clear();
                }
                if let Some(child) = it.get_mut(&k) {
                    sanitize_toml_value(
                        artifact_id,
                        &format!("{ptr}/{k}"),
                        &k,
                        child,
                        path_ctx,
                        secret_refs,
                        sanitized,
                    );
                }
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// 4. Restricted Literal Starlark `.rules` Validator
// ---------------------------------------------------------------------------

/// Validate Codex Starlark `.rules` under a deliberately restricted literal
/// grammar (`prefix_rule(...)` with string/bool/list/dict literals only).
/// Strips `#` comments (preventing comment-borne secret leakage) and quarantines
/// arbitrary expressions, `load(...)`, `def `, or unsupported constructs.
pub fn sanitize_starlark_rules(raw_bytes: &[u8]) -> SanitizedArtifact {
    let Ok(text) = std::str::from_utf8(raw_bytes) else {
        return SanitizedArtifact {
            outcome: ArtifactOutcome::UnsupportedFormat,
            bytes: None,
            secret_refs: Vec::new(),
            notes: vec!["Starlark .rules file is not valid UTF-8".to_string()],
        };
    };

    // Strip full-line comments and reject disallowed constructs before literal scan.
    let mut cleaned_lines = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with("load(")
            || trimmed.starts_with("def ")
            || trimmed.starts_with("import ")
            || trimmed.starts_with("for ")
            || trimmed.starts_with("if ")
            || trimmed.contains("__import__")
            || trimmed.contains("eval(")
            || trimmed.contains("exec(")
        {
            return SanitizedArtifact {
                outcome: ArtifactOutcome::RequiresReview,
                bytes: None,
                secret_refs: Vec::new(),
                notes: vec![
                    "Starlark rule contains dynamic/unsupported construct outside literal prefix_rule grammar".to_string(),
                ],
            };
        }
        cleaned_lines.push(line);
    }

    let cleaned = cleaned_lines.join("\n") + "\n";
    if !validate_literal_prefix_rules(&cleaned) {
        return SanitizedArtifact {
            outcome: ArtifactOutcome::RequiresReview,
            bytes: None,
            secret_refs: Vec::new(),
            notes: vec![
                "Starlark rule did not parse under restricted literal prefix_rule(...) grammar"
                    .to_string(),
            ],
        };
    }

    if let Some(rule) = residual_secret_scan(cleaned.as_bytes()) {
        return SanitizedArtifact {
            outcome: ArtifactOutcome::RejectedSecret,
            bytes: None,
            secret_refs: Vec::new(),
            notes: vec![format!(
                "Starlark rule rejected by residual secret check ({rule})"
            )],
        };
    }

    SanitizedArtifact {
        outcome: ArtifactOutcome::Sanitized,
        bytes: Some(cleaned.into_bytes()),
        secret_refs: Vec::new(),
        notes: Vec::new(),
    }
}

/// Minimal strict recursive-descent checker for one or more `prefix_rule(kw=literal, ...)` calls.
fn validate_literal_prefix_rules(src: &str) -> bool {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let skip_ws = |i: &mut usize| {
        while *i < bytes.len() && bytes[*i].is_ascii_whitespace() {
            *i += 1;
        }
    };
    let mut count = 0usize;
    loop {
        skip_ws(&mut i);
        if i >= bytes.len() {
            return count > 0;
        }
        if !bytes[i..].starts_with(b"prefix_rule") {
            return false;
        }
        i += b"prefix_rule".len();
        skip_ws(&mut i);
        if i >= bytes.len() || bytes[i] != b'(' {
            return false;
        }
        i += 1;
        // Parse comma-separated keyword=literal args until ')'
        loop {
            skip_ws(&mut i);
            if i >= bytes.len() {
                return false;
            }
            if bytes[i] == b')' {
                i += 1;
                break;
            }
            // Identifier
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if i == start {
                return false;
            }
            skip_ws(&mut i);
            if i >= bytes.len() || bytes[i] != b'=' {
                return false;
            }
            i += 1;
            skip_ws(&mut i);
            if !consume_starlark_literal(bytes, &mut i) {
                return false;
            }
            skip_ws(&mut i);
            if i < bytes.len() && bytes[i] == b',' {
                i += 1;
            } else if i < bytes.len() && bytes[i] == b')' {
                // next loop iteration consumes ')'
            } else {
                return false;
            }
        }
        count += 1;
    }
}

fn consume_starlark_literal(bytes: &[u8], i: &mut usize) -> bool {
    while *i < bytes.len() && bytes[*i].is_ascii_whitespace() {
        *i += 1;
    }
    if *i >= bytes.len() {
        return false;
    }
    match bytes[*i] {
        b'"' | b'\'' => {
            let q = bytes[*i];
            *i += 1;
            while *i < bytes.len() {
                if bytes[*i] == b'\\' {
                    *i += 2;
                    continue;
                }
                if bytes[*i] == q {
                    *i += 1;
                    return true;
                }
                *i += 1;
            }
            false
        }
        b'[' => {
            *i += 1;
            loop {
                while *i < bytes.len() && bytes[*i].is_ascii_whitespace() {
                    *i += 1;
                }
                if *i >= bytes.len() {
                    return false;
                }
                if bytes[*i] == b']' {
                    *i += 1;
                    return true;
                }
                if !consume_starlark_literal(bytes, i) {
                    return false;
                }
                while *i < bytes.len() && bytes[*i].is_ascii_whitespace() {
                    *i += 1;
                }
                if *i < bytes.len() && bytes[*i] == b',' {
                    *i += 1;
                } else if *i < bytes.len() && bytes[*i] == b']' {
                    // loop closes
                } else {
                    return false;
                }
            }
        }
        b'{' => {
            *i += 1;
            loop {
                while *i < bytes.len() && bytes[*i].is_ascii_whitespace() {
                    *i += 1;
                }
                if *i >= bytes.len() {
                    return false;
                }
                if bytes[*i] == b'}' {
                    *i += 1;
                    return true;
                }
                if !consume_starlark_literal(bytes, i) {
                    return false;
                }
                while *i < bytes.len() && bytes[*i].is_ascii_whitespace() {
                    *i += 1;
                }
                if *i >= bytes.len() || bytes[*i] != b':' {
                    return false;
                }
                *i += 1;
                if !consume_starlark_literal(bytes, i) {
                    return false;
                }
                while *i < bytes.len() && bytes[*i].is_ascii_whitespace() {
                    *i += 1;
                }
                if *i < bytes.len() && bytes[*i] == b',' {
                    *i += 1;
                } else if *i < bytes.len() && bytes[*i] == b'}' {
                    // loop closes
                } else {
                    return false;
                }
            }
        }
        b'0'..=b'9' => {
            while *i < bytes.len() && bytes[*i].is_ascii_digit() {
                *i += 1;
            }
            true
        }
        _ => {
            for kw in [b"True".as_slice(), b"False".as_slice(), b"None".as_slice()] {
                if bytes[*i..].starts_with(kw) {
                    let end = *i + kw.len();
                    if end == bytes.len()
                        || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                    {
                        *i = end;
                        return true;
                    }
                }
            }
            false
        }
    }
}

// ---------------------------------------------------------------------------
// 5. Global Instruction Managed-Block Stripping, Preservation & Brain Sync
// ---------------------------------------------------------------------------

pub const MANAGED_START_PREFIX: &str = "<!-- constant:start";
pub const MANAGED_END_MARKER: &str = "<!-- constant:end -->";
pub const BRAIN_SYNC_START_MARKER: &str = "<!-- constant:start brain v1 -->";
pub const BRAIN_SYNC_END_MARKER: &str = "<!-- constant:end -->";
pub const BRAIN_SYNC_SEP_LF: &str = "<!-- constant:brain-sep lf -->";
pub const BRAIN_SYNC_SEP_CRLF: &str = "<!-- constant:brain-sep crlf -->";
const UNRECOGNIZED_BRAIN_MARKER_PREFIX: &str = "<!-- constant:brain:";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineEnding {
    Lf,
    CrLf,
}

impl LineEnding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lf => "\n",
            Self::CrLf => "\r\n",
        }
    }

    pub fn sep_marker(self) -> &'static str {
        match self {
            Self::Lf => BRAIN_SYNC_SEP_LF,
            Self::CrLf => BRAIN_SYNC_SEP_CRLF,
        }
    }
}

pub fn detect_line_ending(text: &str) -> LineEnding {
    if text.contains("\r\n") {
        LineEnding::CrLf
    } else {
        LineEnding::Lf
    }
}

fn check_unrecognized_constant_brain_marker(trimmed: &str, in_brain_v1: bool) -> Result<()> {
    if trimmed.starts_with(UNRECOGNIZED_BRAIN_MARKER_PREFIX) {
        bail!(
            "unrecognized or legacy Constant brain marker `{trimmed}`; expected `{BRAIN_SYNC_START_MARKER}` .. `{BRAIN_SYNC_END_MARKER}`"
        );
    }
    if !in_brain_v1 && (trimmed == BRAIN_SYNC_SEP_LF || trimmed == BRAIN_SYNC_SEP_CRLF) {
        bail!(
            "malformed Constant managed block: stray `{trimmed}` outside `{BRAIN_SYNC_START_MARKER}`"
        );
    }
    Ok(())
}

/// Canonical digest of a `brain v1` managed block covering its exact fences and content lines
/// while normalizing out only the synthetic `<!-- constant:brain-sep ... -->` line (so upstream
/// trailing-newline changes during `unpack` do not falsely invalidate local ownership, while ANY
/// edit to rule content or fences changes the digest).
pub fn brain_sync_block_content_sha256(block_text: &str) -> String {
    let mut normalized = String::with_capacity(block_text.len());
    for line in block_text.split_inclusive('\n') {
        let trimmed = line.trim();
        if trimmed == BRAIN_SYNC_SEP_LF || trimmed == BRAIN_SYNC_SEP_CRLF {
            continue;
        }
        let body = line
            .strip_suffix("\r\n")
            .or_else(|| line.strip_suffix('\n'))
            .unwrap_or(line);
        normalized.push_str(body);
        normalized.push('\n');
    }
    crate::alembic::sha256::hex_bytes(normalized.as_bytes())
}

/// Strip valid Constant-managed HTML comment blocks (`<!-- constant:start ... -->`
/// through `<!-- constant:end -->`) to compute a machine-independent portable
/// revision. Accounts for synthetic `<!-- constant:brain-sep lf|crlf -->` separators
/// so files lacking a trailing newline round-trip byte-for-byte. Fails loudly on
/// malformed / unbalanced / unrecognized legacy markers!
pub fn strip_constant_managed_blocks(text: &str) -> Result<String> {
    let mut out = String::with_capacity(text.len());
    let mut in_block = false;
    let mut in_brain_v1 = false;
    let mut expect_sep_line = false;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim();
        check_unrecognized_constant_brain_marker(trimmed, in_brain_v1)?;
        if trimmed.starts_with(MANAGED_START_PREFIX) && trimmed.ends_with("-->") {
            if in_block {
                bail!("malformed Constant managed block: nested start fence");
            }
            if trimmed.starts_with("<!-- constant:start brain")
                && trimmed != BRAIN_SYNC_START_MARKER
            {
                bail!(
                    "unrecognized Constant brain sync fence `{trimmed}`; expected `{BRAIN_SYNC_START_MARKER}`"
                );
            }
            in_block = true;
            in_brain_v1 = trimmed == BRAIN_SYNC_START_MARKER;
            expect_sep_line = in_brain_v1;
            continue;
        }
        if trimmed == MANAGED_END_MARKER {
            if !in_block {
                bail!("malformed Constant managed block: unexpected end fence");
            }
            in_block = false;
            in_brain_v1 = false;
            expect_sep_line = false;
            continue;
        }
        if in_block {
            if expect_sep_line {
                expect_sep_line = false;
                if trimmed == BRAIN_SYNC_SEP_CRLF {
                    if let Some(stripped) = out.strip_suffix("\r\n") {
                        out.truncate(stripped.len());
                    }
                } else if trimmed == BRAIN_SYNC_SEP_LF
                    && let Some(stripped) = out.strip_suffix('\n')
                {
                    out.truncate(stripped.len());
                }
            }
            continue;
        }
        out.push_str(line);
    }
    if in_block {
        bail!("malformed Constant managed block: unclosed start fence");
    }
    Ok(out)
}

/// Extract destination's existing valid Constant-managed blocks so they are
/// preserved untouched when updating a global instruction file.
pub fn extract_constant_managed_blocks(text: &str) -> Result<String> {
    let mut blocks = String::new();
    let mut in_block = false;
    let mut in_brain_v1 = false;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim();
        check_unrecognized_constant_brain_marker(trimmed, in_brain_v1)?;
        if trimmed.starts_with(MANAGED_START_PREFIX) && trimmed.ends_with("-->") {
            if in_block {
                bail!("malformed Constant managed block: nested start fence");
            }
            if trimmed.starts_with("<!-- constant:start brain")
                && trimmed != BRAIN_SYNC_START_MARKER
            {
                bail!(
                    "unrecognized Constant brain sync fence `{trimmed}`; expected `{BRAIN_SYNC_START_MARKER}`"
                );
            }
            in_block = true;
            in_brain_v1 = trimmed == BRAIN_SYNC_START_MARKER;
            blocks.push_str(line);
            continue;
        }
        if trimmed == MANAGED_END_MARKER {
            if !in_block {
                bail!("malformed Constant managed block: unexpected end fence");
            }
            blocks.push_str(line);
            in_block = false;
            in_brain_v1 = false;
            continue;
        }
        if in_block {
            blocks.push_str(line);
        }
    }
    if in_block {
        bail!("malformed Constant managed block: unclosed start fence");
    }
    Ok(blocks)
}

fn rewrite_leading_brain_sep(blocks: &str, new_sep: Option<LineEnding>) -> String {
    let mut lines = blocks.split_inclusive('\n');
    let Some(first) = lines.next() else {
        return String::new();
    };
    if first.trim() != BRAIN_SYNC_START_MARKER {
        return blocks.to_string();
    }
    let eol = detect_line_ending(blocks);
    let mut out = String::with_capacity(blocks.len() + 36);
    out.push_str(first);
    if let Some(sep_eol) = new_sep {
        out.push_str(sep_eol.sep_marker());
        out.push_str(eol.as_str());
    }
    let mut checked_second = false;
    for line in lines {
        if !checked_second {
            checked_second = true;
            let trimmed = line.trim();
            if trimmed == BRAIN_SYNC_SEP_LF || trimmed == BRAIN_SYNC_SEP_CRLF {
                continue;
            }
        }
        out.push_str(line);
    }
    out
}

pub fn apply_instruction_preserving_managed_blocks(
    incoming_portable: &str,
    existing_local: Option<&str>,
) -> Result<String> {
    // Reject malformed fences in incoming or existing content!
    let clean_incoming = strip_constant_managed_blocks(incoming_portable)?;
    let Some(local) = existing_local else {
        return Ok(clean_incoming);
    };
    let local_blocks = extract_constant_managed_blocks(local)?;
    if local_blocks.is_empty() {
        return Ok(clean_incoming);
    }
    let eol = if clean_incoming.is_empty() {
        detect_line_ending(&local_blocks)
    } else {
        detect_line_ending(&clean_incoming)
    };
    let needs_sep = !clean_incoming.is_empty() && !clean_incoming.ends_with('\n');
    let adjusted_blocks = rewrite_leading_brain_sep(&local_blocks, needs_sep.then_some(eol));
    let mut merged = clean_incoming;
    if needs_sep {
        merged.push_str(eol.as_str());
    }
    merged.push_str(&adjusted_blocks);
    Ok(merged)
}

/// Byte-exact span of the single owned `<!-- constant:start brain v1 -->` .. `<!-- constant:end -->`
/// block inside a destination instruction file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrainSyncBlockSpan {
    /// Byte offset of the start fence line (`<!-- constant:start brain v1 -->`).
    pub start_byte: usize,
    /// Byte offset immediately after the end fence line (`<!-- constant:end -->\n` or EOF).
    pub end_byte: usize,
    /// Byte offset including any synthetic leading separator newline inserted solely to place the
    /// start fence on its own line (`sep_start_byte <= start_byte`).
    pub sep_start_byte: usize,
    /// Raw on-disk bytes of the block (`&text[start_byte..end_byte]`).
    pub block_text: String,
    /// Synthetic leading separator declared inside the block, if any.
    pub added_sep: Option<LineEnding>,
}

/// Locate and validate the optional `<!-- constant:start brain v1 -->` block in `text`.
/// Rejects malformed/nested/unclosed/unexpected fences, unrecognized `<!-- constant:brain:`
/// markers, unknown `brain vN` versions, and duplicate `brain v1` ownership blocks!
pub fn scan_brain_sync_block(text: &str) -> Result<Option<BrainSyncBlockSpan>> {
    let mut found: Option<BrainSyncBlockSpan> = None;
    let mut in_block = false;
    let mut in_brain_v1 = false;
    let mut brain_start = 0usize;
    let mut expect_sep_line = false;
    let mut added_sep: Option<LineEnding> = None;
    let mut offset = 0usize;

    for line in text.split_inclusive('\n') {
        let line_len = line.len();
        let trimmed = line.trim();
        check_unrecognized_constant_brain_marker(trimmed, in_brain_v1)?;
        if trimmed.starts_with(MANAGED_START_PREFIX) && trimmed.ends_with("-->") {
            if in_block {
                bail!("malformed Constant managed block: nested start fence");
            }
            if trimmed.starts_with("<!-- constant:start brain")
                && trimmed != BRAIN_SYNC_START_MARKER
            {
                bail!(
                    "unrecognized Constant brain sync fence `{trimmed}`; expected `{BRAIN_SYNC_START_MARKER}`"
                );
            }
            in_block = true;
            if trimmed == BRAIN_SYNC_START_MARKER {
                if found.is_some() {
                    bail!(
                        "duplicate `{BRAIN_SYNC_START_MARKER}` ownership block detected; refusing ambiguous edit"
                    );
                }
                in_brain_v1 = true;
                brain_start = offset;
                expect_sep_line = true;
                added_sep = None;
            }
            offset += line_len;
            continue;
        }
        if trimmed == MANAGED_END_MARKER {
            if !in_block {
                bail!("malformed Constant managed block: unexpected end fence");
            }
            let end_byte = offset + line_len;
            if in_brain_v1 {
                let sep_start_byte = match added_sep {
                    Some(LineEnding::CrLf) if text[..brain_start].ends_with("\r\n") => {
                        brain_start - 2
                    }
                    Some(LineEnding::Lf) if text[..brain_start].ends_with('\n') => brain_start - 1,
                    _ => brain_start,
                };
                found = Some(BrainSyncBlockSpan {
                    start_byte: brain_start,
                    end_byte,
                    sep_start_byte,
                    block_text: text[brain_start..end_byte].to_string(),
                    added_sep,
                });
            }
            in_block = false;
            in_brain_v1 = false;
            expect_sep_line = false;
            added_sep = None;
            offset = end_byte;
            continue;
        }
        if in_brain_v1 && expect_sep_line {
            expect_sep_line = false;
            if trimmed == BRAIN_SYNC_SEP_CRLF {
                added_sep = Some(LineEnding::CrLf);
            } else if trimmed == BRAIN_SYNC_SEP_LF {
                added_sep = Some(LineEnding::Lf);
            }
        }
        offset += line_len;
    }
    if in_block {
        bail!("malformed Constant managed block: unclosed start fence");
    }
    Ok(found)
}

/// Render a deterministic `<!-- constant:start brain v1 -->` managed block using the target
/// file's exact line endings (`LF` or `CRLF`).
pub fn render_brain_sync_block(
    source_label: &str,
    rule_lines: &[String],
    line_ending: LineEnding,
    added_sep: Option<LineEnding>,
) -> String {
    let eol = line_ending.as_str();
    let mut out = String::new();
    out.push_str(BRAIN_SYNC_START_MARKER);
    out.push_str(eol);
    if let Some(sep) = added_sep {
        out.push_str(sep.sep_marker());
        out.push_str(eol);
    }
    out.push_str(&format!(
        "<!-- constant:brain-source {source_label} -->{eol}"
    ));
    for line in rule_lines {
        out.push_str(line);
        out.push_str(eol);
    }
    out.push_str(BRAIN_SYNC_END_MARKER);
    out.push_str(eol);
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BrainSyncSpliceOutcome {
    /// Destination already holds the exact desired block (zero bytes changed).
    Unchanged {
        block_sha256: String,
        content_sha256: String,
        added_sep: Option<LineEnding>,
    },
    /// Destination needs an exact byte-preserving insert or in-place replacement.
    Updated {
        rendered_file: String,
        block_text: String,
        block_sha256: String,
        content_sha256: String,
        added_sep: Option<LineEnding>,
    },
    /// An existing `brain v1` block is unowned or was manually edited locally — refuse overwrite!
    LocalEditConflict {
        observed_block_text: String,
        observed_block_sha256: String,
        expected_content_sha256: Option<String>,
    },
}

/// Byte-exact insert or in-place replacement of the `<!-- constant:start brain v1 -->` block.
/// Preserves every byte outside the owned region, preserves CRLF/LF and trailing-newline state,
/// and requires matching local ownership (`expected_existing_content_sha256`) before modifying an
/// existing `brain v1` block!
pub fn splice_brain_sync_block(
    existing: Option<&str>,
    source_label: &str,
    rule_lines: &[String],
    expected_existing_content_sha256: Option<&str>,
) -> Result<BrainSyncSpliceOutcome> {
    let text = existing.unwrap_or("");
    let eol = detect_line_ending(text);
    let existing_span = scan_brain_sync_block(text)?;

    if let Some(span) = existing_span {
        let obs_raw_sha = crate::alembic::sha256::hex_bytes(span.block_text.as_bytes());
        let obs_content_sha = brain_sync_block_content_sha256(&span.block_text);
        let owned_matches = expected_existing_content_sha256
            .is_some_and(|exp| exp.eq_ignore_ascii_case(&obs_content_sha));
        if !owned_matches {
            return Ok(BrainSyncSpliceOutcome::LocalEditConflict {
                observed_block_text: span.block_text,
                observed_block_sha256: obs_raw_sha,
                expected_content_sha256: expected_existing_content_sha256.map(str::to_string),
            });
        }
        let desired_block = render_brain_sync_block(source_label, rule_lines, eol, span.added_sep);
        let desired_raw_sha = crate::alembic::sha256::hex_bytes(desired_block.as_bytes());
        let desired_content_sha = brain_sync_block_content_sha256(&desired_block);
        if span.block_text == desired_block {
            return Ok(BrainSyncSpliceOutcome::Unchanged {
                block_sha256: desired_raw_sha,
                content_sha256: desired_content_sha,
                added_sep: span.added_sep,
            });
        }
        let mut rendered =
            String::with_capacity(text.len() - span.block_text.len() + desired_block.len());
        rendered.push_str(&text[..span.start_byte]);
        rendered.push_str(&desired_block);
        rendered.push_str(&text[span.end_byte..]);
        return Ok(BrainSyncSpliceOutcome::Updated {
            rendered_file: rendered,
            block_text: desired_block,
            block_sha256: desired_raw_sha,
            content_sha256: desired_content_sha,
            added_sep: span.added_sep,
        });
    }

    let needs_sep = !text.is_empty() && !text.ends_with('\n');
    let added_sep = needs_sep.then_some(eol);
    let desired_block = render_brain_sync_block(source_label, rule_lines, eol, added_sep);
    let desired_raw_sha = crate::alembic::sha256::hex_bytes(desired_block.as_bytes());
    let desired_content_sha = brain_sync_block_content_sha256(&desired_block);
    let mut rendered = String::with_capacity(text.len() + desired_block.len() + 2);
    rendered.push_str(text);
    if needs_sep {
        rendered.push_str(eol.as_str());
    }
    rendered.push_str(&desired_block);
    Ok(BrainSyncSpliceOutcome::Updated {
        rendered_file: rendered,
        block_text: desired_block,
        block_sha256: desired_raw_sha,
        content_sha256: desired_content_sha,
        added_sep,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BrainSyncRemoveOutcome {
    /// No `brain v1` block present in file.
    Absent,
    /// Owned `brain v1` block removed cleanly, restoring surrounding bytes verbatim.
    Removed { remaining_file: String },
    /// Existing `brain v1` block is unowned or was manually edited locally — refuse removal!
    LocalEditConflict {
        observed_block_text: String,
        observed_block_sha256: String,
        expected_content_sha256: Option<String>,
    },
}

/// Remove ONLY the owned `<!-- constant:start brain v1 -->` block (and its synthetic leading
/// separator when no authored lines follow), restoring every surrounding byte verbatim.
pub fn remove_brain_sync_block(
    existing: &str,
    expected_existing_content_sha256: Option<&str>,
) -> Result<BrainSyncRemoveOutcome> {
    let Some(span) = scan_brain_sync_block(existing)? else {
        return Ok(BrainSyncRemoveOutcome::Absent);
    };
    let obs_raw_sha = crate::alembic::sha256::hex_bytes(span.block_text.as_bytes());
    let obs_content_sha = brain_sync_block_content_sha256(&span.block_text);
    let owned_matches = expected_existing_content_sha256
        .is_some_and(|exp| exp.eq_ignore_ascii_case(&obs_content_sha));
    if !owned_matches {
        return Ok(BrainSyncRemoveOutcome::LocalEditConflict {
            observed_block_text: span.block_text,
            observed_block_sha256: obs_raw_sha,
            expected_content_sha256: expected_existing_content_sha256.map(str::to_string),
        });
    }
    let after = &existing[span.end_byte..];
    // Strip the synthetic leading separator ONLY when nothing follows the block (preserving line
    // separation if the user later appended authored text after the block).
    let cut_start = if after.is_empty() {
        span.sep_start_byte
    } else {
        span.start_byte
    };
    let mut remaining = String::with_capacity(cut_start + after.len());
    remaining.push_str(&existing[..cut_start]);
    remaining.push_str(after);
    Ok(BrainSyncRemoveOutcome::Removed {
        remaining_file: remaining,
    })
}

// ---------------------------------------------------------------------------
// 6. Destination Rendering for Tier 2 Configs (Disable unresolved secrets!)
// ---------------------------------------------------------------------------

pub struct RenderedWiringOutput {
    pub bytes: Vec<u8>,
    pub unresolved_secrets: Vec<String>,
    pub unresolved_paths: Vec<String>,
    pub disabled_servers: Vec<String>,
    /// Keys/servers that already existed on destination with a DIFFERENT value (never overwritten on first-time merge — P0-03!).
    pub conflicting_keys: Vec<String>,
    /// Resolved destination executable paths (bound by content digest in wiring `plan_sha256` — P1-04!).
    pub resolved_executables: Vec<String>,
}

/// Render a portable `.claude.json` payload merged cleanly onto Machine B's
/// existing `.claude.json` (preserving unrelated local account/telemetry/trust
/// fields, NEVER overwriting same-name existing MCP servers, and NEVER overwriting
/// workspace trust — P0-03 & P0-05!).
pub fn render_claude_global_patch(
    portable_bytes: &[u8],
    existing_local: Option<&[u8]>,
    dest: &DestPathContext<'_>,
) -> Result<RenderedWiringOutput> {
    let portable = parse_json_value_no_duplicate_keys(portable_bytes)?;
    let mut base = match existing_local {
        Some(raw) if !raw.is_empty() => parse_json_value_no_duplicate_keys(raw)?,
        _ => Value::Object(Map::new()),
    };
    let Some(base_obj) = base.as_object_mut() else {
        bail!("destination .claude.json is not a JSON object");
    };

    let mut unresolved_secrets = Vec::new();
    let mut unresolved_paths = Vec::new();
    let mut disabled_servers = Vec::new();
    let mut conflicting_keys = Vec::new();
    let mut resolved_executables = Vec::new();

    if let Some(mcp_raw) = portable.get("mcpServers") {
        let Some(mcp_obj) = mcp_raw.as_object() else {
            conflicting_keys.push("mcpServers.$malformed".to_string());
            return Ok(RenderedWiringOutput {
                bytes: serde_json::to_vec_pretty(&base)?,
                unresolved_secrets,
                unresolved_paths,
                disabled_servers,
                conflicting_keys,
                resolved_executables,
            });
        };
        if !mcp_obj.is_empty() {
            let dest_mcp = base_obj
                .entry("mcpServers".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(dest_map) = dest_mcp.as_object_mut() {
                for (srv_name, srv_val) in mcp_obj {
                    if !is_semantically_valid_mcp_server(srv_val) {
                        conflicting_keys.push(format!("mcpServers.{srv_name}.$malformed"));
                        continue;
                    }
                    let mut srv_unresolved = false;
                    let mut resolved = resolve_json_value_for_dest(
                        srv_val,
                        "",
                        dest,
                        "claude",
                        &mut unresolved_secrets,
                        &mut unresolved_paths,
                        &mut resolved_executables,
                        &mut srv_unresolved,
                    )?;
                    collect_interpreter_script_deps(
                        &resolved,
                        &mut resolved_executables,
                        &mut unresolved_paths,
                        &mut srv_unresolved,
                    );
                    if srv_unresolved && let Some(obj) = resolved.as_object_mut() {
                        obj.insert("disabled".to_string(), Value::Bool(true));
                        disabled_servers.push(srv_name.clone());
                    }
                    if let Some(existing_srv) = dest_map.get(srv_name)
                        && existing_srv != &resolved
                    {
                        conflicting_keys.push(format!("mcpServers.{srv_name}"));
                        continue;
                    }
                    dest_map.insert(srv_name.clone(), resolved);
                }
            } else {
                // Destination `mcpServers` is a non-object JSON value -> explicit shape conflict (P1-25)!
                conflicting_keys.push("mcpServers.$shape".to_string());
            }
        }
    }

    if let Some(proj_raw) = portable.get("projectMcpServers") {
        let Some(proj_list) = proj_raw.as_array() else {
            conflicting_keys.push("projectMcpServers.$malformed".to_string());
            return Ok(RenderedWiringOutput {
                bytes: serde_json::to_vec_pretty(&base)?,
                unresolved_secrets,
                unresolved_paths,
                disabled_servers,
                conflicting_keys,
                resolved_executables,
            });
        };
        for (item_idx, item) in proj_list.iter().enumerate() {
            let Some(pref_val) = item.get("path_ref") else {
                conflicting_keys.push(format!("projects.{item_idx}.$malformed"));
                continue;
            };
            let Ok(pref) = serde_json::from_value::<PathRef>(pref_val.clone()) else {
                conflicting_keys.push(format!("projects.{item_idx}.$malformed"));
                continue;
            };
            let Some(dest_proj_path) = dest.resolve(&pref)? else {
                let diag = cap_diag(format!("{pref:?}"));
                unresolved_paths.push(diag.clone());
                // Do NOT silently skip unbound project MCP entries while acknowledging
                // the full portable revision as installed (P1-25)!
                conflicting_keys.push(format!("projects.unresolved:{diag}"));
                continue;
            };
            let Some(mcp_obj) = item.get("mcpServers").and_then(Value::as_object) else {
                conflicting_keys.push(format!("projects.{dest_proj_path}.$malformed"));
                continue;
            };
            let projects_entry = base_obj
                .entry("projects".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(projects_map) = projects_entry.as_object_mut() {
                let proj_entry = projects_map
                    .entry(dest_proj_path.clone())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Some(proj_map) = proj_entry.as_object_mut() {
                    let dest_mcp = proj_map
                        .entry("mcpServers".to_string())
                        .or_insert_with(|| Value::Object(Map::new()));
                    if let Some(dest_map) = dest_mcp.as_object_mut() {
                        for (srv_name, srv_val) in mcp_obj {
                            if !is_semantically_valid_mcp_server(srv_val) {
                                conflicting_keys.push(format!(
                                    "projects.{dest_proj_path}.mcpServers.{srv_name}.$malformed"
                                ));
                                continue;
                            }
                            let mut srv_unresolved = false;
                            let mut resolved = resolve_json_value_for_dest(
                                srv_val,
                                "",
                                dest,
                                "claude",
                                &mut unresolved_secrets,
                                &mut unresolved_paths,
                                &mut resolved_executables,
                                &mut srv_unresolved,
                            )?;
                            collect_interpreter_script_deps(
                                &resolved,
                                &mut resolved_executables,
                                &mut unresolved_paths,
                                &mut srv_unresolved,
                            );
                            if srv_unresolved && let Some(obj) = resolved.as_object_mut() {
                                obj.insert("disabled".to_string(), Value::Bool(true));
                                disabled_servers.push(srv_name.clone());
                            }
                            if let Some(existing_srv) = dest_map.get(srv_name)
                                && existing_srv != &resolved
                            {
                                conflicting_keys.push(format!("projects.mcpServers.{srv_name}"));
                                continue;
                            }
                            dest_map.insert(srv_name.clone(), resolved);
                        }
                    } else {
                        conflicting_keys
                            .push(format!("projects.{dest_proj_path}.mcpServers.$shape"));
                    }
                } else {
                    conflicting_keys.push(format!("projects.{dest_proj_path}.$shape"));
                }
            } else {
                conflicting_keys.push("projects.$shape".to_string());
            }
        }
    }

    Ok(RenderedWiringOutput {
        bytes: serde_json::to_vec_pretty(&base)?,
        unresolved_secrets,
        unresolved_paths,
        disabled_servers,
        conflicting_keys,
        resolved_executables,
    })
}

/// Render a generic runtime JSON config (`settings.json`, `settings.local.json`,
/// `opencode.json`, `gemini/settings.json`) merged schema-aware onto Machine B's
/// existing local config (preserving destination `permissions`, unrelated local MCP
/// servers, providers, and credentials, and flagging same-name collisions instead of
/// overwriting — P0-03 & P0-05) while disabling any server with unresolved secrets
/// or missing executables (P1-05).
pub fn render_runtime_json_for_dest(
    portable_bytes: &[u8],
    existing_local: Option<&[u8]>,
    dest: &DestPathContext<'_>,
    runtime: &str,
) -> Result<RenderedWiringOutput> {
    let portable = parse_json_value_no_duplicate_keys(portable_bytes)?;
    let mut unresolved_secrets = Vec::new();
    let mut unresolved_paths = Vec::new();
    let mut disabled_servers = Vec::new();
    let mut conflicting_keys = Vec::new();
    let mut resolved_executables = Vec::new();
    let mut any_unresolved = false;

    let mut resolved = resolve_json_value_for_dest(
        &portable,
        "",
        dest,
        runtime,
        &mut unresolved_secrets,
        &mut unresolved_paths,
        &mut resolved_executables,
        &mut any_unresolved,
    )?;

    // Never import Claude authority/hook-disabling keys (`permissions`, `disableAllHooks`,
    // `allowManagedHooksOnly`, etc.) or OpenCode `permission`/`permissions` authority rules
    // (including nested OpenCode `agent.<name>.permission` / `mode.<name>.permission` — P0-05)!
    if runtime == "claude" {
        filter_claude_settings_allowlist(&mut resolved);
    } else if runtime == "opencode" {
        strip_json_keys_recursive(&mut resolved, &["permission", "permissions"]);
    }

    // Flag unresolved hook commands (missing executables or unparsed shell strings) so
    // non-MCP hook configurations are never silently installed broken (P1-05)!
    if let Some(hooks_val) = resolved.get("hooks")
        && (json_contains_unresolved_secret(hooks_val) || json_contains_unresolved_path(hooks_val))
    {
        conflicting_keys.push("hooks.unresolved".to_string());
    }
    if any_unresolved
        && resolved.get("hooks").is_some()
        && !unresolved_paths.is_empty()
        && !conflicting_keys.iter().any(|k| k == "hooks.unresolved")
    {
        // Check if any hook command failed executable resolution (`missing_exec:` / `shell_command:`)!
        if unresolved_paths
            .iter()
            .any(|p| p.starts_with("missing_exec:") || p.starts_with("shell_command:"))
        {
            conflicting_keys.push("hooks.unresolved_executable".to_string());
        }
    }

    // Collect local script files invoked by interpreter commands (`python3 /path/script.py`,
    // `node /path/server.js`, `sh /path/run.sh`) so `plan_sha256` binds BOTH existing AND
    // missing/relative script dependencies (`P1-04` & `P1-05`)!
    let mut had_unresolved_script = false;
    collect_interpreter_script_deps(
        &resolved,
        &mut resolved_executables,
        &mut unresolved_paths,
        &mut had_unresolved_script,
    );
    if had_unresolved_script
        && resolved.get("hooks").is_some()
        && !conflicting_keys
            .iter()
            .any(|k| k == "hooks.unresolved_script")
    {
        let mut hooks_script_bad = false;
        let mut dummy_execs = Vec::new();
        let mut dummy_paths = Vec::new();
        if let Some(hv) = resolved.get("hooks") {
            collect_interpreter_script_deps(
                hv,
                &mut dummy_execs,
                &mut dummy_paths,
                &mut hooks_script_bad,
            );
        }
        if hooks_script_bad {
            conflicting_keys.push("hooks.unresolved_script".to_string());
        }
    }

    // Validate MCP server map shapes explicitly (`P1-25`) and disable any MCP server containing
    // unresolved secrets, unresolved paths, missing executables, or missing/relative scripts (`P1-05` & `P1-28`).
    if let Some(root) = resolved.as_object_mut() {
        for mcp_key in ["mcpServers", "mcp"] {
            if let Some(raw_val) = root.get_mut(mcp_key) {
                let Some(mcps) = raw_val.as_object_mut() else {
                    conflicting_keys.push(format!("{mcp_key}.$malformed"));
                    continue;
                };
                let mut malformed_names = Vec::new();
                for (name, srv) in mcps.iter_mut() {
                    if !is_semantically_valid_mcp_server(srv) {
                        conflicting_keys.push(format!("{mcp_key}.{name}.$malformed"));
                        malformed_names.push(name.clone());
                        continue;
                    }
                    let cmd_str = match srv.get("command").or_else(|| srv.get("cmd")) {
                        Some(Value::String(s)) => Some(s.as_str()),
                        // OpenCode local MCP command array: ONLY element [0] is the executable (P1-28)!
                        Some(Value::Array(arr)) => arr.first().and_then(Value::as_str),
                        _ => None,
                    };
                    let missing_exec = cmd_str.is_some_and(|cmd| {
                        !cmd.starts_with("UNRESOLVED_PATH:")
                            && resolve_command_executable(cmd).is_none()
                    });
                    let mut srv_missing_script = false;
                    let mut tmp_execs = Vec::new();
                    let mut tmp_paths = Vec::new();
                    collect_interpreter_script_deps(
                        srv,
                        &mut tmp_execs,
                        &mut tmp_paths,
                        &mut srv_missing_script,
                    );
                    if (json_contains_unresolved_secret(srv)
                        || json_contains_unresolved_path(srv)
                        || missing_exec
                        || srv_missing_script)
                        && let Some(obj) = srv.as_object_mut()
                    {
                        obj.insert("disabled".to_string(), Value::Bool(true));
                        disabled_servers.push(name.clone());
                    }
                }
                for bad in malformed_names {
                    mcps.remove(&bad);
                }
            }
        }
    }

    // Additive non-destructive merge onto Machine B's existing config: never silently
    // overwrite same-name servers, providers, or existing top-level keys (P0-03)!
    let merged = match existing_local {
        Some(raw) if !raw.is_empty() => {
            let mut base = parse_json_value_no_duplicate_keys(raw)?;
            if let (Some(base_obj), Some(inc_obj)) = (base.as_object_mut(), resolved.as_object()) {
                for (k, v) in inc_obj {
                    if (runtime == "claude"
                        && (!CLAUDE_PORTABLE_SETTINGS_ALLOWLIST_V1.contains(&k.as_str())
                            || CLAUDE_PROTECTED_AUTHORITY_KEYS.contains(&k.as_str())))
                        || (runtime == "opencode"
                            && matches!(k.as_str(), "permission" | "permissions"))
                    {
                        continue;
                    }
                    if matches!(
                        k.as_str(),
                        "mcpServers" | "mcp" | "provider" | "agent" | "agents" | "mode"
                    ) && let Some(inc_map) = v.as_object()
                    {
                        let dest_entry = base_obj
                            .entry(k.clone())
                            .or_insert_with(|| Value::Object(Map::new()));
                        if let Some(dest_map) = dest_entry.as_object_mut() {
                            for (ek, ev) in inc_map {
                                if let Some(existing_ev) = dest_map.get(ek) {
                                    // For OpenCode nested agent/mode objects, strip local
                                    // `permission`/`permissions` before comparing so destination
                                    // agent authority is preserved and never silently weakened (P0-05)!
                                    let eq = if runtime == "opencode"
                                        && matches!(k.as_str(), "agent" | "agents" | "mode")
                                    {
                                        let mut a = existing_ev.clone();
                                        let mut b = ev.clone();
                                        strip_json_keys_recursive(
                                            &mut a,
                                            &["permission", "permissions"],
                                        );
                                        strip_json_keys_recursive(
                                            &mut b,
                                            &["permission", "permissions"],
                                        );
                                        a == b
                                    } else {
                                        existing_ev == ev
                                    };
                                    if !eq {
                                        conflicting_keys.push(format!("{k}.{ek}"));
                                    }
                                    continue;
                                }
                                dest_map.insert(ek.clone(), ev.clone());
                            }
                            continue;
                        }
                    }
                    if let Some(existing_v) = base_obj.get(k)
                        && existing_v != v
                    {
                        conflicting_keys.push(k.clone());
                        continue;
                    }
                    base_obj.insert(k.clone(), v.clone());
                }
                base
            } else {
                // Existing destination JSON is valid non-object JSON (e.g. array/primitive):
                // NEVER silently replace it with an incoming object (P0-03)!
                conflicting_keys.push("$root".to_string());
                base
            }
        }
        _ => resolved,
    };

    Ok(RenderedWiringOutput {
        bytes: serde_json::to_vec_pretty(&merged)?,
        unresolved_secrets,
        unresolved_paths,
        disabled_servers,
        conflicting_keys,
        resolved_executables,
    })
}

/// Render a portable Codex `config.toml` onto Machine B, preserving ALL local
/// Machine B policy/permission profiles (`approval_policy`, `approvals_reviewer`,
/// `sandbox_mode`, `sandbox_workspace_write`, `default_permissions`, `permissions`,
/// `profiles`, `sandbox_permissions`, `projects` — P0-05), merging `mcp_servers.<name>`
/// (supporting BOTH `[table]` AND inline `{ ... }` outer & child tables — P1-05)
/// without overwriting same-name conflicting local servers (P0-03), redacting destination
/// TOML parse errors (P0-04), and disabling any server with unresolved secrets/paths/executables!
pub fn render_codex_toml_patch(
    portable_bytes: &[u8],
    existing_local: Option<&[u8]>,
    dest: &DestPathContext<'_>,
) -> Result<RenderedWiringOutput> {
    let portable_text =
        std::str::from_utf8(portable_bytes).context("portable Codex config.toml is not UTF-8")?;
    let mut incoming_doc: DocumentMut = portable_text.parse().map_err(|_| {
        anyhow::anyhow!("portable Codex config.toml failed to parse (syntax error redacted)")
    })?;

    let mut base_doc: DocumentMut = match existing_local {
        Some(raw) if !raw.is_empty() => std::str::from_utf8(raw)
            .context("destination Codex config.toml is not UTF-8")?
            .parse()
            .map_err(|_| {
                anyhow::anyhow!(
                    "destination Codex config.toml failed to parse (syntax error redacted to prevent credential disclosure)"
                )
            })?,
        _ => DocumentMut::new(),
    };

    let mut unresolved_secrets = Vec::new();
    let mut unresolved_paths = Vec::new();
    let mut disabled_servers = Vec::new();
    let mut conflicting_keys = Vec::new();
    let mut resolved_executables = Vec::new();

    resolve_toml_table_for_dest(
        incoming_doc.as_table_mut(),
        dest,
        &mut unresolved_secrets,
        &mut unresolved_paths,
        &mut resolved_executables,
    )?;

    // Validate resolved incoming Codex TOML `[mcp_servers.*]` transport exclusivity & typed maps
    // on receiver (`P1-25`), matching JSON MCP strict validation!
    if let Some(mcps_item) = incoming_doc.get("mcp_servers")
        && let Some(err) =
            validate_toml_mcp_servers_item(mcps_item, "incoming portable config.toml")
    {
        bail!("{err}");
    }

    // Disable any `mcp_servers.<name>` (supporting BOTH `[mcp_servers]` Table AND
    // `mcp_servers = { ... }` InlineTable outer maps, plus Table/InlineTable children — P1-05)!
    match incoming_doc.get_mut("mcp_servers") {
        Some(Item::Table(mcps)) => {
            let names: Vec<String> = mcps.iter().map(|(k, _)| k.to_string()).collect();
            for name in names {
                match mcps.get_mut(&name) {
                    Some(Item::Table(srv))
                        if toml_table_contains_unresolved(srv)
                            || toml_table_has_missing_exec(srv) =>
                    {
                        srv.insert("enabled", toml_edit::value(false));
                        disabled_servers.push(name);
                    }
                    Some(Item::Value(TomlValue::InlineTable(it)))
                        if toml_inline_table_contains_unresolved(it)
                            || toml_inline_has_missing_exec(it) =>
                    {
                        it.insert("enabled", TomlValue::from(false));
                        disabled_servers.push(name);
                    }
                    _ => {}
                }
            }
        }
        Some(Item::Value(TomlValue::InlineTable(mcps))) => {
            let names: Vec<String> = mcps.iter().map(|(k, _)| k.to_string()).collect();
            for name in names {
                if let Some(TomlValue::InlineTable(it)) = mcps.get_mut(&name)
                    && (toml_inline_table_contains_unresolved(it)
                        || toml_inline_has_missing_exec(it))
                {
                    it.insert("enabled", TomlValue::from(false));
                    disabled_servers.push(name);
                }
            }
        }
        _ => {}
    }

    // Collect local script files invoked by interpreter commands inside Codex TOML
    // (`mcp_servers.*.command + args` AND `notify` arrays — P1-04 & P1-05)!
    let mut toml_unresolved_script = false;
    collect_toml_interpreter_script_deps(
        incoming_doc.as_table(),
        &mut resolved_executables,
        &mut unresolved_paths,
        &mut toml_unresolved_script,
    );
    // Validate Codex `notify` external command array executable AND interpreter scripts explicitly (P1-05)!
    if let Some(Item::Value(TomlValue::Array(notify_arr))) = incoming_doc.get("notify") {
        let mut notify_bad = false;
        if let Some(TomlValue::String(fs)) = notify_arr.get(0) {
            let exe = fs.value().as_str();
            if resolve_command_executable(exe).is_none() {
                notify_bad = true;
            } else {
                let args: Vec<&str> = notify_arr
                    .iter()
                    .skip(1)
                    .filter_map(|v| v.as_str())
                    .collect();
                let mut dummy_execs = Vec::new();
                let mut dummy_paths = Vec::new();
                analyze_command_script_deps(
                    exe,
                    &args,
                    &mut dummy_execs,
                    &mut dummy_paths,
                    &mut notify_bad,
                );
            }
        } else {
            notify_bad = true;
        }
        if notify_arr.iter().any(toml_val_contains_unresolved) {
            notify_bad = true;
        }
        if notify_bad {
            conflicting_keys.push("notify.unresolved".to_string());
        }
    }

    // Merge incoming portable keys onto Machine B's doc while NEVER overwriting
    // Machine B's local Codex 0.177.3 execution policy, permission profiles, approval
    // routing, legacy `profile` selector, or trust (P0-05 & P1-20), and NEVER overwriting
    // same-name conflicting local entries (P0-03)!
    let protected = [
        "approval_policy",
        "approvals_reviewer",
        "sandbox_mode",
        "sandbox_workspace_write",
        "default_permissions",
        "permissions",
        "profile",
        "profiles",
        "sandbox_permissions",
        "projects",
    ];
    for (k, v) in incoming_doc.iter() {
        if protected.contains(&k) {
            continue;
        }
        if k == "mcp_servers" {
            if let Item::Table(inc_mcps) = v {
                if !base_doc.contains_key("mcp_servers") {
                    base_doc.insert("mcp_servers", Item::Table(Table::new()));
                }
                if let Some(Item::Table(dest_mcps)) = base_doc.get_mut("mcp_servers") {
                    for (srv_name, srv_item) in inc_mcps.iter() {
                        if let Some(existing_srv) = dest_mcps.get(srv_name)
                            && !toml_items_structurally_equal(existing_srv, srv_item)
                        {
                            conflicting_keys.push(format!("mcp_servers.{srv_name}"));
                            continue;
                        }
                        dest_mcps.insert(srv_name, srv_item.clone());
                    }
                    continue;
                }
            } else if let Item::Value(TomlValue::InlineTable(inc_mcps)) = v {
                if !base_doc.contains_key("mcp_servers") {
                    base_doc.insert("mcp_servers", Item::Table(Table::new()));
                }
                if let Some(Item::Table(dest_mcps)) = base_doc.get_mut("mcp_servers") {
                    for (srv_name, srv_val) in inc_mcps.iter() {
                        let srv_item = Item::Value(srv_val.clone());
                        if let Some(existing_srv) = dest_mcps.get(srv_name)
                            && !toml_items_structurally_equal(existing_srv, &srv_item)
                        {
                            conflicting_keys.push(format!("mcp_servers.{srv_name}"));
                            continue;
                        }
                        dest_mcps.insert(srv_name, srv_item);
                    }
                    continue;
                }
            }
        }
        if let Some(existing_item) = base_doc.get(k)
            && !toml_items_structurally_equal(existing_item, v)
        {
            conflicting_keys.push(k.to_string());
            continue;
        }
        base_doc.insert(k, v.clone());
    }

    Ok(RenderedWiringOutput {
        bytes: base_doc.to_string().into_bytes(),
        unresolved_secrets,
        unresolved_paths,
        disabled_servers,
        conflicting_keys,
        resolved_executables,
    })
}

/// True recursive structural comparison for `toml_edit::Item` (comparing ALL nested
/// child tables, inline tables, arrays, array-of-tables, and primitive values — NEVER
/// relying on `Table::to_string()` which omits nested sub-tables — P0-03 & P1-25!).
fn toml_items_structurally_equal(a: &Item, b: &Item) -> bool {
    match (a, b) {
        (Item::None, Item::None) => true,
        (Item::Value(va), Item::Value(vb)) => toml_values_structurally_equal(va, vb),
        (Item::Table(ta), Item::Table(tb)) => toml_tables_structurally_equal(ta, tb),
        (Item::Table(ta), Item::Value(TomlValue::InlineTable(tb))) => toml_table_eq_inline(ta, tb),
        (Item::Value(TomlValue::InlineTable(ta)), Item::Table(tb)) => toml_table_eq_inline(tb, ta),
        (Item::ArrayOfTables(aa), Item::ArrayOfTables(ab)) => {
            aa.len() == ab.len()
                && aa
                    .iter()
                    .zip(ab.iter())
                    .all(|(ta, tb)| toml_tables_structurally_equal(ta, tb))
        }
        _ => false,
    }
}

fn toml_tables_structurally_equal(a: &Table, b: &Table) -> bool {
    let ka: BTreeMap<&str, &Item> = a.iter().filter(|(_, v)| !v.is_none()).collect();
    let kb: BTreeMap<&str, &Item> = b.iter().filter(|(_, v)| !v.is_none()).collect();
    ka.len() == kb.len()
        && ka.iter().all(|(k, va)| {
            kb.get(k)
                .is_some_and(|vb| toml_items_structurally_equal(va, vb))
        })
}

fn toml_table_eq_inline(t: &Table, it: &toml_edit::InlineTable) -> bool {
    let kt: BTreeMap<&str, &Item> = t.iter().filter(|(_, v)| !v.is_none()).collect();
    let ki: BTreeMap<&str, &TomlValue> = it.iter().collect();
    kt.len() == ki.len()
        && kt.iter().all(|(k, vt)| {
            ki.get(k).is_some_and(|vi| match *vt {
                Item::Value(v) => toml_values_structurally_equal(v, vi),
                Item::Table(sub) => match *vi {
                    TomlValue::InlineTable(sub_i) => toml_table_eq_inline(sub, sub_i),
                    _ => false,
                },
                _ => false,
            })
        })
}

fn toml_values_structurally_equal(a: &TomlValue, b: &TomlValue) -> bool {
    match (a, b) {
        (TomlValue::String(sa), TomlValue::String(sb)) => sa.value() == sb.value(),
        (TomlValue::Integer(ia), TomlValue::Integer(ib)) => ia.value() == ib.value(),
        (TomlValue::Float(fa), TomlValue::Float(fb)) => {
            fa.value().to_bits() == fb.value().to_bits()
        }
        (TomlValue::Boolean(ba), TomlValue::Boolean(bb)) => ba.value() == bb.value(),
        (TomlValue::Datetime(da), TomlValue::Datetime(db)) => da.value() == db.value(),
        (TomlValue::Array(aa), TomlValue::Array(ab)) => {
            aa.len() == ab.len()
                && aa
                    .iter()
                    .zip(ab.iter())
                    .all(|(x, y)| toml_values_structurally_equal(x, y))
        }
        (TomlValue::InlineTable(ia), TomlValue::InlineTable(ib)) => {
            let ka: BTreeMap<&str, &TomlValue> = ia.iter().collect();
            let kb: BTreeMap<&str, &TomlValue> = ib.iter().collect();
            ka.len() == kb.len()
                && ka.iter().all(|(k, va)| {
                    kb.get(k)
                        .is_some_and(|vb| toml_values_structurally_equal(va, vb))
                })
        }
        _ => false,
    }
}

fn toml_table_has_missing_exec(table: &Table) -> bool {
    let Some(cmd) = table
        .get("command")
        .or_else(|| table.get("cmd"))
        .and_then(|v| v.as_str())
    else {
        return false;
    };
    if !cmd.starts_with("{\"$constant_path\":")
        && !cmd.starts_with("UNRESOLVED_PATH:")
        && resolve_command_executable(cmd).is_none()
    {
        return true;
    }
    if let Some(Item::Value(TomlValue::Array(args))) = table.get("args") {
        let arg_strs: Vec<&str> = args.iter().filter_map(|v| v.as_str()).collect();
        let mut dummy_execs = Vec::new();
        let mut dummy_paths = Vec::new();
        let mut bad = false;
        analyze_command_script_deps(cmd, &arg_strs, &mut dummy_execs, &mut dummy_paths, &mut bad);
        if bad {
            return true;
        }
    }
    false
}

fn toml_inline_has_missing_exec(it: &toml_edit::InlineTable) -> bool {
    let Some(cmd) = it
        .get("command")
        .or_else(|| it.get("cmd"))
        .and_then(|v| v.as_str())
    else {
        return false;
    };
    if !cmd.starts_with("{\"$constant_path\":")
        && !cmd.starts_with("UNRESOLVED_PATH:")
        && resolve_command_executable(cmd).is_none()
    {
        return true;
    }
    if let Some(TomlValue::Array(args)) = it.get("args") {
        let arg_strs: Vec<&str> = args.iter().filter_map(|v| v.as_str()).collect();
        let mut dummy_execs = Vec::new();
        let mut dummy_paths = Vec::new();
        let mut bad = false;
        analyze_command_script_deps(cmd, &arg_strs, &mut dummy_execs, &mut dummy_paths, &mut bad);
        if bad {
            return true;
        }
    }
    false
}

fn toml_table_contains_unresolved(table: &Table) -> bool {
    table
        .iter()
        .any(|(_, item)| toml_item_contains_unresolved(item))
}

fn toml_inline_table_contains_unresolved(it: &toml_edit::InlineTable) -> bool {
    it.iter().any(|(_, v)| toml_val_contains_unresolved(v))
}

fn toml_item_contains_unresolved(item: &Item) -> bool {
    match item {
        Item::Table(t) => toml_table_contains_unresolved(t),
        Item::ArrayOfTables(arr) => arr.iter().any(toml_table_contains_unresolved),
        Item::Value(v) => toml_val_contains_unresolved(v),
        Item::None => false,
    }
}

fn toml_val_contains_unresolved(val: &TomlValue) -> bool {
    match val {
        TomlValue::String(s) => {
            let v = s.value();
            v.contains("${CONSTANT_SECRET_")
                || v.starts_with("{\"$constant_path\":")
                || v.starts_with("UNRESOLVED_PATH:")
        }
        TomlValue::Array(arr) => arr.iter().any(toml_val_contains_unresolved),
        TomlValue::InlineTable(it) => toml_inline_table_contains_unresolved(it),
        _ => false,
    }
}

fn resolve_toml_table_for_dest(
    table: &mut Table,
    dest: &DestPathContext<'_>,
    unresolved_secrets: &mut Vec<String>,
    unresolved_paths: &mut Vec<String>,
    resolved_executables: &mut Vec<String>,
) -> Result<()> {
    let keys: Vec<String> = table.iter().map(|(k, _)| k.to_string()).collect();
    for k in keys {
        if let Some(item) = table.get_mut(&k) {
            match item {
                Item::Table(t) => {
                    resolve_toml_table_for_dest(
                        t,
                        dest,
                        unresolved_secrets,
                        unresolved_paths,
                        resolved_executables,
                    )?;
                }
                Item::ArrayOfTables(arr) => {
                    for t in arr.iter_mut() {
                        resolve_toml_table_for_dest(
                            t,
                            dest,
                            unresolved_secrets,
                            unresolved_paths,
                            resolved_executables,
                        )?;
                    }
                }
                Item::Value(v) => {
                    resolve_toml_val_for_dest(
                        v,
                        &k,
                        dest,
                        unresolved_secrets,
                        unresolved_paths,
                        resolved_executables,
                    )?;
                }
                Item::None => {}
            }
        }
    }
    Ok(())
}

fn resolve_toml_val_for_dest(
    val: &mut TomlValue,
    key_hint: &str,
    dest: &DestPathContext<'_>,
    unresolved_secrets: &mut Vec<String>,
    unresolved_paths: &mut Vec<String>,
    resolved_executables: &mut Vec<String>,
) -> Result<()> {
    match val {
        TomlValue::String(fs) => {
            let s = fs.value().clone();
            if s.contains("${CONSTANT_SECRET_") {
                let diag = extract_secret_slot_placeholder(&s)
                    .map(str::to_string)
                    .unwrap_or_else(|| cap_diag(s));
                unresolved_secrets.push(cap_diag(diag));
                return Ok(());
            }
            if s.starts_with("{\"$constant_path\":")
                && let Ok(parsed) = serde_json::from_str::<Value>(&s)
                && let Some(pref_val) = parsed.get(PATH_REF_TAG)
                && let Ok(pref) = serde_json::from_value::<PathRef>(pref_val.clone())
            {
                match dest.resolve(&pref)? {
                    Some(resolved) => {
                        if matches!(key_hint, "command" | "cmd" | "executable") {
                            if is_existing_executable(Path::new(&resolved)) {
                                resolved_executables.push(resolved.clone());
                            } else {
                                let d = sha256::hex_bytes(resolved.as_bytes());
                                unresolved_paths.push(format!("missing_exec:sha256:{}", &d[..16]));
                            }
                        }
                        *val = TomlValue::from(resolved);
                    }
                    None => unresolved_paths.push(cap_diag(format!("{pref:?}"))),
                }
            } else if matches!(key_hint, "command" | "cmd" | "executable") && !s.is_empty() {
                // Never expose raw scalar command strings in `resolved_executables` or `unresolved_paths`,
                // AND never resolve bare/relative paths against Constant's own cwd (P0-09 & P1-05)!
                if s.contains(char::is_whitespace) {
                    let d = sha256::hex_bytes(s.as_bytes());
                    unresolved_paths.push(format!("shell_command:sha256:{}", &d[..16]));
                } else if let Some(found) = resolve_command_executable(&s) {
                    resolved_executables.push(found);
                } else {
                    let d = sha256::hex_bytes(s.as_bytes());
                    unresolved_paths.push(format!("missing_exec:sha256:{}", &d[..16]));
                }
            }
        }
        TomlValue::Array(arr) => {
            for (idx, elem) in arr.iter_mut().enumerate() {
                // Codex `notify = [exe, arg1, ...]` treats element 0 as an executable (P1-05)!
                let elem_hint = if key_hint == "notify" && idx == 0 {
                    "command"
                } else {
                    key_hint
                };
                resolve_toml_val_for_dest(
                    elem,
                    elem_hint,
                    dest,
                    unresolved_secrets,
                    unresolved_paths,
                    resolved_executables,
                )?;
            }
        }
        TomlValue::InlineTable(it) => {
            let keys: Vec<String> = it.iter().map(|(k, _)| k.to_string()).collect();
            for k in keys {
                if let Some(child) = it.get_mut(&k) {
                    resolve_toml_val_for_dest(
                        child,
                        &k,
                        dest,
                        unresolved_secrets,
                        unresolved_paths,
                        resolved_executables,
                    )?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn resolve_json_value_for_dest(
    val: &Value,
    key_hint: &str,
    dest: &DestPathContext<'_>,
    runtime: &str,
    unresolved_secrets: &mut Vec<String>,
    unresolved_paths: &mut Vec<String>,
    resolved_executables: &mut Vec<String>,
    had_unresolved_secret: &mut bool,
) -> Result<Value> {
    match val {
        Value::Object(map) => {
            if map.len() == 1
                && let Some(pref_val) = map.get(PATH_REF_TAG)
            {
                let pref: PathRef = serde_json::from_value(pref_val.clone())
                    .context("invalid $constant_path entry")?;
                return match dest.resolve(&pref)? {
                    Some(resolved) => {
                        if matches!(key_hint, "command" | "cmd" | "executable" | "bin") {
                            resolved_executables.push(resolved.clone());
                            if !is_existing_executable(Path::new(&resolved)) {
                                unresolved_paths.push(cap_diag(format!("missing_exec:{resolved}")));
                                *had_unresolved_secret = true;
                            }
                        }
                        Ok(Value::String(resolved))
                    }
                    None => {
                        unresolved_paths.push(cap_diag(format!("{pref:?}")));
                        *had_unresolved_secret = true;
                        Ok(Value::String(cap_diag(format!("UNRESOLVED_PATH:{pref:?}"))))
                    }
                };
            }
            let mut out = Map::new();
            for (k, v) in map {
                out.insert(
                    k.clone(),
                    resolve_json_value_for_dest(
                        v,
                        k,
                        dest,
                        runtime,
                        unresolved_secrets,
                        unresolved_paths,
                        resolved_executables,
                        had_unresolved_secret,
                    )?,
                );
            }
            Ok(Value::Object(out))
        }
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            let is_command_array = matches!(key_hint, "command" | "cmd");
            for (idx, elem) in arr.iter().enumerate() {
                // OpenCode `"command": [executable, arg1, arg2, ...]` (P1-28):
                // ONLY element 0 is an executable; elements 1.. are CLI arguments!
                let elem_hint = if is_command_array {
                    if idx == 0 { "executable" } else { "args" }
                } else {
                    key_hint
                };
                out.push(resolve_json_value_for_dest(
                    elem,
                    elem_hint,
                    dest,
                    runtime,
                    unresolved_secrets,
                    unresolved_paths,
                    resolved_executables,
                    had_unresolved_secret,
                )?);
            }
            Ok(Value::Array(out))
        }
        Value::String(s) => {
            if extract_secret_slot_placeholder(s).is_some() {
                if runtime == "opencode" {
                    // OpenCode natively expands `{env:VAR}` — replace ONLY the
                    // `${CONSTANT_SECRET_...}` substring(s) so combined args like
                    // `--token=${CONSTANT_SECRET_...}` preserve their `--token=` prefix (P1-28)!
                    let mut out = s.clone();
                    while let Some(slot) = extract_secret_slot_placeholder(&out).map(str::to_string)
                    {
                        let needle = format!("${{{slot}}}");
                        let repl = format!("{{env:{slot}}}");
                        out = out.replacen(&needle, &repl, 1);
                    }
                    return Ok(Value::String(out));
                }
                if let Some(slot) = extract_secret_slot_placeholder(s) {
                    unresolved_secrets.push(cap_diag(slot.to_string()));
                }
                *had_unresolved_secret = true;
            } else if matches!(key_hint, "command" | "cmd" | "executable" | "bin") && !s.is_empty()
            {
                // Never expose raw scalar command strings in `resolved_executables` or `unresolved_paths`,
                // AND never resolve bare/relative paths against Constant's own cwd (P0-09 & P1-05)!
                if s.contains(char::is_whitespace) {
                    let d = sha256::hex_bytes(s.as_bytes());
                    unresolved_paths.push(format!("shell_command:sha256:{}", &d[..16]));
                    *had_unresolved_secret = true;
                } else if let Some(found) = resolve_command_executable(s) {
                    resolved_executables.push(found);
                } else if !s.starts_with("UNRESOLVED_PATH:") {
                    let d = sha256::hex_bytes(s.as_bytes());
                    unresolved_paths.push(format!("missing_exec:sha256:{}", &d[..16]));
                    *had_unresolved_secret = true;
                }
            }
            Ok(Value::String(s.clone()))
        }
        other => Ok(other.clone()),
    }
}

fn strip_json_keys_recursive(val: &mut Value, keys: &[&str]) {
    match val {
        Value::Object(map) => {
            for k in keys {
                map.remove(*k);
            }
            for child in map.values_mut() {
                strip_json_keys_recursive(child, keys);
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                strip_json_keys_recursive(item, keys);
            }
        }
        _ => {}
    }
}

fn is_wrapper_basename(exe: &str) -> bool {
    let base = Path::new(exe)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(exe)
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "env" | "timeout" | "nice" | "nohup" | "stdbuf" | "caffeinate" | "sudo" | "doas" | "exec"
    )
}

fn is_versioned_interpreter_name(base: &str, prefix: &str) -> bool {
    if base == prefix {
        return true;
    }
    let Some(rest) = base.strip_prefix(prefix) else {
        return false;
    };
    let mut chars = rest.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_digit() && chars.all(|c| c.is_ascii_digit() || c == '.')
}

fn is_direct_script_interpreter(exe: &str) -> bool {
    let base = Path::new(exe)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(exe)
        .to_ascii_lowercase();
    matches!(base.as_str(), "sh" | "bash" | "zsh" | "dash" | "nodejs")
        || is_versioned_interpreter_name(&base, "python")
        || is_versioned_interpreter_name(&base, "node")
        || is_versioned_interpreter_name(&base, "ruby")
        || is_versioned_interpreter_name(&base, "perl")
        || is_versioned_interpreter_name(&base, "php")
}

fn is_interpreter_basename(exe: &str) -> bool {
    let base = Path::new(exe)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(exe)
        .to_ascii_lowercase();
    is_direct_script_interpreter(exe) || matches!(base.as_str(), "deno" | "bun" | "uv" | "npx")
}

fn is_probable_script_path_arg(exe: &str, arg: &str) -> bool {
    if arg.is_empty()
        || arg.starts_with('-')
        || arg.starts_with("http://")
        || arg.starts_with("https://")
    {
        return false;
    }
    if arg.starts_with("UNRESOLVED_PATH:") {
        return true;
    }
    let base = Path::new(exe)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(exe)
        .to_ascii_lowercase();
    // Package runners (`npx`, `uv`): only treat explicit filesystem paths or script extensions
    // (never scoped npm packages like `@modelcontextprotocol/server-github`) as local script paths.
    if matches!(base.as_str(), "npx" | "uv") {
        if arg.starts_with('@') {
            return false;
        }
        return arg.starts_with('/')
            || arg.starts_with("./")
            || arg.starts_with("../")
            || arg.starts_with("~/")
            || arg.ends_with(".py")
            || arg.ends_with(".js")
            || arg.ends_with(".mjs")
            || arg.ends_with(".cjs")
            || arg.ends_with(".ts")
            || arg.ends_with(".tsx");
    }
    if arg.starts_with('@') {
        return false;
    }
    // Direct script interpreters (`python3`, `node`, `sh`, `bash`, `ruby`, `perl`, `php`):
    // the first positional non-flag argument IS the script path, EVEN IF extensionless (`P1-04` & `P1-05`)!
    if is_direct_script_interpreter(exe) {
        return true;
    }
    arg.starts_with('/')
        || arg.starts_with("./")
        || arg.starts_with("../")
        || arg.starts_with("~/")
        || arg.contains('/')
        || arg.contains('\\')
        || arg.ends_with(".py")
        || arg.ends_with(".js")
        || arg.ends_with(".mjs")
        || arg.ends_with(".cjs")
        || arg.ends_with(".ts")
        || arg.ends_with(".tsx")
        || arg.ends_with(".sh")
        || arg.ends_with(".bash")
        || arg.ends_with(".zsh")
        || arg.ends_with(".rb")
        || arg.ends_with(".pl")
        || arg.ends_with(".php")
}

/// Analyze a command + argv invocation for wrapper commands (`env`, `timeout`, `sudo`, ...),
/// opaque inline-code execution (`-c`, `-e`, `--eval`, ...), preload flags (`--require`, `--import`),
/// and positional script dependencies (including extensionless scripts — `P1-04` & `P1-05`).
fn analyze_command_script_deps(
    exe: &str,
    args: &[&str],
    resolved_executables: &mut Vec<String>,
    unresolved_paths: &mut Vec<String>,
    had_unresolved: &mut bool,
) {
    let base = Path::new(exe)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(exe)
        .to_ascii_lowercase();

    // Unwrap simple `env [VAR=VAL ...] <real_exe> <real_args...>` OR flag unsupported wrappers!
    if is_wrapper_basename(exe) {
        if base == "env" {
            let mut idx = 0usize;
            while idx < args.len() {
                let a = args[idx];
                if a == "--" {
                    idx += 1;
                    break;
                }
                if a.starts_with('-') {
                    // `env -S` or other option-bearing wrapper forms cannot be statically verified -> flag!
                    let d = sha256::hex_bytes(format!("{exe} {}", args.join(" ")).as_bytes());
                    unresolved_paths.push(format!("unsupported_exec_wrapper:sha256:{}", &d[..16]));
                    *had_unresolved = true;
                    return;
                }
                if a.contains('=') && !a.starts_with('/') && !a.starts_with('.') {
                    idx += 1;
                    continue;
                }
                break;
            }
            if let Some(&inner_exe) = args.get(idx) {
                if inner_exe.contains(char::is_whitespace) {
                    let d = sha256::hex_bytes(inner_exe.as_bytes());
                    unresolved_paths.push(format!("shell_command:sha256:{}", &d[..16]));
                    *had_unresolved = true;
                    return;
                }
                if let Some(found) = resolve_command_executable(inner_exe) {
                    resolved_executables.push(found);
                } else {
                    let d = sha256::hex_bytes(inner_exe.as_bytes());
                    unresolved_paths.push(format!("missing_exec:sha256:{}", &d[..16]));
                    *had_unresolved = true;
                }
                analyze_command_script_deps(
                    inner_exe,
                    &args[idx + 1..],
                    resolved_executables,
                    unresolved_paths,
                    had_unresolved,
                );
                return;
            }
        }
        let d = sha256::hex_bytes(format!("{exe} {}", args.join(" ")).as_bytes());
        unresolved_paths.push(format!("unsupported_exec_wrapper:sha256:{}", &d[..16]));
        *had_unresolved = true;
        return;
    }

    if !is_interpreter_basename(exe) {
        return;
    }

    let mut i = 0usize;
    let mut after_double_dash = false;
    while i < args.len() {
        let arg = args[i];
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if !after_double_dash {
            let is_python = is_versioned_interpreter_name(&base, "python");
            let is_ruby_or_perl = is_versioned_interpreter_name(&base, "ruby")
                || is_versioned_interpreter_name(&base, "perl");
            let is_php = is_versioned_interpreter_name(&base, "php");
            let is_js_ts = is_versioned_interpreter_name(&base, "node")
                || matches!(base.as_str(), "nodejs" | "deno" | "bun" | "tsx" | "ts-node");
            let is_shell = matches!(
                base.as_str(),
                "sh" | "bash" | "zsh" | "dash" | "ash" | "ksh"
            );

            // Inline code execution (`-c`, `-e`, `--eval`, `-p`, `--print`, `php -r`, including
            // attached short forms like `-cprint(1)` or `-e...` — `P1-04`!): opaque execution form
            // whose dependencies cannot be verified in `plan_sha256` -> flag!
            let is_inline_code = matches!(arg, "-c" | "-e" | "--eval" | "-p" | "--print")
                || arg.starts_with("--eval=")
                || arg.starts_with("--print=")
                || ((is_python || is_shell) && arg.starts_with("-c"))
                || ((is_js_ts || is_ruby_or_perl) && arg.starts_with("-e"))
                || (is_php && (arg == "-r" || arg.starts_with("-r")));
            if is_inline_code {
                let d = sha256::hex_bytes(format!("{exe} {}", args.join(" ")).as_bytes());
                unresolved_paths.push(format!("inline_code_exec:sha256:{}", &d[..16]));
                *had_unresolved = true;
                return;
            }
            // Python `-m <module>` (or attached `-m<module>`) runs an installed module, not a script.
            if is_python && (arg == "-m" || arg.starts_with("-m")) {
                return;
            }
            // Preload/import flags whose argument is itself a script/module dependency!
            if matches!(
                arg,
                "-r" | "--require" | "--import" | "--loader" | "--experimental-loader"
            ) {
                if let Some(&dep) = args.get(i + 1)
                    && (dep.starts_with('/')
                        || dep.starts_with("./")
                        || dep.starts_with("../")
                        || dep.starts_with("~/")
                        || dep.contains('/'))
                {
                    record_interpreter_script_dep(
                        dep,
                        resolved_executables,
                        unresolved_paths,
                        had_unresolved,
                    );
                }
                i += 2;
                continue;
            }
            if let Some(dep) = arg
                .strip_prefix("--require=")
                .or_else(|| arg.strip_prefix("--import="))
                .or_else(|| arg.strip_prefix("--loader="))
                .or_else(|| arg.strip_prefix("--experimental-loader="))
            {
                if dep.starts_with('/')
                    || dep.starts_with("./")
                    || dep.starts_with("../")
                    || dep.starts_with("~/")
                    || dep.contains('/')
                {
                    record_interpreter_script_dep(
                        dep,
                        resolved_executables,
                        unresolved_paths,
                        had_unresolved,
                    );
                }
                i += 1;
                continue;
            }
            // Interpreter-specific value-taking flags whose next arg is a flag value (NOT the script!).
            // NEVER treat Python's boolean `-I` (isolated mode) as value-taking — only Ruby/Perl
            // consume a path argument after `-I` (`P1-04`)!
            let takes_next_value = (is_python
                && matches!(arg, "-W" | "-X" | "--check-hash-based-pycs"))
                || (is_ruby_or_perl && matches!(arg, "-I" | "-C"))
                || (is_js_ts
                    && matches!(
                        arg,
                        "-C" | "--conditions"
                            | "--env-file"
                            | "--title"
                            | "--max-old-space-size"
                            | "--tsconfig"
                            | "--config"
                            | "--import-map"
                    ))
                || (is_shell && matches!(arg, "-o" | "+o"));
            if takes_next_value {
                i += 2;
                continue;
            }
            if arg.starts_with('-') {
                i += 1;
                continue;
            }
        }
        if is_probable_script_path_arg(exe, arg) {
            record_interpreter_script_dep(
                arg,
                resolved_executables,
                unresolved_paths,
                had_unresolved,
            );
        }
        break;
    }
}

fn record_interpreter_script_dep(
    script: &str,
    resolved_executables: &mut Vec<String>,
    unresolved_paths: &mut Vec<String>,
    had_unresolved: &mut bool,
) {
    let p = Path::new(script);
    if p.is_absolute() && p.is_file() {
        resolved_executables.push(script.to_string());
    } else {
        // Bind missing OR cwd-relative script dependencies into `exec_fingerprints` (as
        // `missing:sha256:...`) AND classify them as unresolved (`P1-04` & `P1-05`)!
        resolved_executables.push(script.to_string());
        let d = sha256::hex_bytes(script.as_bytes());
        unresolved_paths.push(format!("missing_script:sha256:{}", &d[..16]));
        *had_unresolved = true;
    }
}

fn collect_toml_value_interpreter_deps(
    val: &TomlValue,
    resolved_executables: &mut Vec<String>,
    unresolved_paths: &mut Vec<String>,
    had_unresolved: &mut bool,
) {
    match val {
        TomlValue::InlineTable(it) => {
            if let Some(exe) = it
                .get("command")
                .or_else(|| it.get("cmd"))
                .and_then(|v| v.as_str())
                && let Some(TomlValue::Array(args)) = it.get("args")
            {
                let arg_strs: Vec<&str> = args.iter().filter_map(|v| v.as_str()).collect();
                analyze_command_script_deps(
                    exe,
                    &arg_strs,
                    resolved_executables,
                    unresolved_paths,
                    had_unresolved,
                );
            }
            if let Some(TomlValue::Array(notify)) = it.get("notify")
                && let Some(exe) = notify.get(0).and_then(|v| v.as_str())
            {
                let arg_strs: Vec<&str> =
                    notify.iter().skip(1).filter_map(|v| v.as_str()).collect();
                analyze_command_script_deps(
                    exe,
                    &arg_strs,
                    resolved_executables,
                    unresolved_paths,
                    had_unresolved,
                );
            }
            for (_, child) in it.iter() {
                collect_toml_value_interpreter_deps(
                    child,
                    resolved_executables,
                    unresolved_paths,
                    had_unresolved,
                );
            }
        }
        TomlValue::Array(arr) => {
            for child in arr.iter() {
                collect_toml_value_interpreter_deps(
                    child,
                    resolved_executables,
                    unresolved_paths,
                    had_unresolved,
                );
            }
        }
        _ => {}
    }
}

fn collect_toml_interpreter_script_deps(
    table: &Table,
    resolved_executables: &mut Vec<String>,
    unresolved_paths: &mut Vec<String>,
    had_unresolved: &mut bool,
) {
    if let Some(Item::Value(TomlValue::String(exe_s))) =
        table.get("command").or_else(|| table.get("cmd"))
    {
        let exe = exe_s.value().as_str();
        if let Some(Item::Value(TomlValue::Array(args))) = table.get("args") {
            let arg_strs: Vec<&str> = args.iter().filter_map(|v| v.as_str()).collect();
            analyze_command_script_deps(
                exe,
                &arg_strs,
                resolved_executables,
                unresolved_paths,
                had_unresolved,
            );
        }
    }
    if let Some(Item::Value(TomlValue::Array(notify))) = table.get("notify")
        && let Some(exe) = notify.get(0).and_then(|v| v.as_str())
    {
        let arg_strs: Vec<&str> = notify.iter().skip(1).filter_map(|v| v.as_str()).collect();
        analyze_command_script_deps(
            exe,
            &arg_strs,
            resolved_executables,
            unresolved_paths,
            had_unresolved,
        );
    }
    for (_, item) in table.iter() {
        match item {
            Item::Table(sub) => collect_toml_interpreter_script_deps(
                sub,
                resolved_executables,
                unresolved_paths,
                had_unresolved,
            ),
            Item::ArrayOfTables(arr) => {
                for sub in arr.iter() {
                    collect_toml_interpreter_script_deps(
                        sub,
                        resolved_executables,
                        unresolved_paths,
                        had_unresolved,
                    );
                }
            }
            Item::Value(v) => collect_toml_value_interpreter_deps(
                v,
                resolved_executables,
                unresolved_paths,
                had_unresolved,
            ),
            _ => {}
        }
    }
}

fn collect_interpreter_script_deps(
    val: &Value,
    resolved_executables: &mut Vec<String>,
    unresolved_paths: &mut Vec<String>,
    had_unresolved: &mut bool,
) {
    match val {
        Value::Object(map) => {
            // Check `"command": "python3", "args": ["/path/to/script", ...]` OR
            // `"command": ["python3", "/path/to/script", ...]`.
            let (exe_opt, arg_strs): (Option<&str>, Vec<&str>) =
                match map.get("command").or_else(|| map.get("cmd")) {
                    Some(Value::String(exe)) => {
                        let args = map
                            .get("args")
                            .and_then(Value::as_array)
                            .map(|a| a.iter().filter_map(Value::as_str).collect())
                            .unwrap_or_default();
                        (Some(exe.as_str()), args)
                    }
                    Some(Value::Array(arr)) => {
                        let exe = arr.first().and_then(Value::as_str);
                        let args = arr.iter().skip(1).filter_map(Value::as_str).collect();
                        (exe, args)
                    }
                    _ => (None, Vec::new()),
                };
            if let Some(exe) = exe_opt {
                analyze_command_script_deps(
                    exe,
                    &arg_strs,
                    resolved_executables,
                    unresolved_paths,
                    had_unresolved,
                );
            }
            for child in map.values() {
                collect_interpreter_script_deps(
                    child,
                    resolved_executables,
                    unresolved_paths,
                    had_unresolved,
                );
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_interpreter_script_deps(
                    item,
                    resolved_executables,
                    unresolved_paths,
                    had_unresolved,
                );
            }
        }
        _ => {}
    }
}

fn extract_secret_slot_placeholder(s: &str) -> Option<&str> {
    let start = s.find("${CONSTANT_SECRET_")?;
    let rest = &s[start + 2..];
    let end = rest.find('}')?;
    Some(&rest[..end])
}

fn json_contains_unresolved_secret(val: &Value) -> bool {
    match val {
        Value::String(s) => s.contains("${CONSTANT_SECRET_"),
        Value::Array(a) => a.iter().any(json_contains_unresolved_secret),
        Value::Object(m) => m.values().any(json_contains_unresolved_secret),
        _ => false,
    }
}

fn json_contains_unresolved_path(val: &Value) -> bool {
    match val {
        Value::String(s) => s.starts_with("UNRESOLVED_PATH:"),
        Value::Array(a) => a.iter().any(json_contains_unresolved_path),
        Value::Object(m) => m.values().any(json_contains_unresolved_path),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// 7. Universal Skills & Symlink Intent Discovery
// ---------------------------------------------------------------------------

/// Discover all runtime skill symlinks pointing to (or dangling from) the
/// universal skills hub (`~/.agents/skills`), preserving broken links as
/// unresolved records without ever following links into unrelated plugin trees.
pub fn discover_skill_links(
    skills_hub: &Path,
    runtime_skill_dirs: &[(&str, PathBuf)],
) -> Result<Vec<SkillLink>> {
    let hub_canon = fs::canonicalize(skills_hub).ok();
    let mut valid_skill_ids = BTreeSet::new();
    if skills_hub.is_dir() {
        for entry_res in fs::read_dir(skills_hub)
            .with_context(|| format!("failed to enumerate skills hub {}", skills_hub.display()))?
        {
            let entry = entry_res?;
            if let Some(name) = entry.file_name().to_str()
                && !name.starts_with('.')
                && entry.path().is_dir()
            {
                if valid_skill_ids.len() >= crate::brain::archive::MAX_MEMBERS {
                    bail!(
                        "skills hub {} exceeds hard inventory limit ({} entries — P1-03)",
                        skills_hub.display(),
                        crate::brain::archive::MAX_MEMBERS
                    );
                }
                valid_skill_ids.insert(name.to_string());
            }
        }
    }

    let mut links = Vec::new();
    for (runtime, dir) in runtime_skill_dirs {
        if !dir.is_dir() {
            continue;
        }
        let mut names: Vec<PathBuf> = Vec::new();
        for entry_res in fs::read_dir(dir)
            .with_context(|| format!("failed to enumerate skill dir {}", dir.display()))?
        {
            if names.len() >= crate::brain::archive::MAX_MEMBERS {
                bail!(
                    "runtime skill dir {} exceeds hard inventory limit ({} entries — P1-03)",
                    dir.display(),
                    crate::brain::archive::MAX_MEMBERS
                );
            }
            names.push(entry_res?.path());
        }
        names.sort();
        for entry_path in names {
            let Some(link_name) = entry_path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if link_name.starts_with('.') {
                continue;
            }
            let meta = fs::symlink_metadata(&entry_path)
                .with_context(|| format!("failed to stat {}", entry_path.display()))?;
            if !meta.file_type().is_symlink() {
                continue;
            }
            let raw_target = fs::read_link(&entry_path)
                .with_context(|| format!("failed to read symlink {}", entry_path.display()))?;
            let resolved_target = if raw_target.is_absolute() {
                raw_target.clone()
            } else {
                dir.join(&raw_target)
            };

            if !resolved_target.exists() {
                links.push(SkillLink {
                    runtime: (*runtime).to_string(),
                    link_name: link_name.to_string(),
                    skill_id: None,
                    target_relative_path: None,
                    state: SkillLinkState::Broken,
                });
                continue;
            }

            let Ok(target_canon) = fs::canonicalize(&resolved_target) else {
                links.push(SkillLink {
                    runtime: (*runtime).to_string(),
                    link_name: link_name.to_string(),
                    skill_id: None,
                    target_relative_path: None,
                    state: SkillLinkState::Broken,
                });
                continue;
            };

            if let Some(ref hub_c) = hub_canon
                && let Ok(rel) = target_canon.strip_prefix(hub_c)
            {
                let rel_str = rel
                    .components()
                    .filter_map(|c| match c {
                        std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("/");
                let top_id = rel
                    .components()
                    .next()
                    .and_then(|c| c.as_os_str().to_str())
                    .map(ToString::to_string);
                if !rel_str.is_empty()
                    && top_id
                        .as_deref()
                        .is_some_and(|id| valid_skill_ids.contains(id))
                {
                    links.push(SkillLink {
                        runtime: (*runtime).to_string(),
                        link_name: link_name.to_string(),
                        skill_id: top_id,
                        target_relative_path: Some(rel_str),
                        state: SkillLinkState::Valid,
                    });
                    continue;
                }
            }

            links.push(SkillLink {
                runtime: (*runtime).to_string(),
                link_name: link_name.to_string(),
                skill_id: None,
                target_relative_path: None,
                state: SkillLinkState::External,
            });
        }
    }
    Ok(links)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ctx() -> SourcePathContext {
        SourcePathContext {
            home: PathBuf::from("/Users/alice"),
            claude_home: PathBuf::from("/Users/alice/.claude"),
            codex_home: PathBuf::from("/Users/alice/.codex"),
            gemini_home: PathBuf::from("/Users/alice/.gemini"),
            opencode_config_home: PathBuf::from("/Users/alice/.config/opencode"),
            skills_hub: PathBuf::from("/Users/alice/.agents/skills"),
            repo_paths: vec![(
                PathBuf::from("/Users/alice/dev/billing"),
                "sha256:repo-billing-1".to_string(),
            )],
        }
    }

    #[test]
    fn claude_global_json_allowlist_strips_account_trust_and_secrets() {
        let raw = br#"{
          "oauthAccount": {"email": "alice@example.com", "accessToken": "sk-ant-secret1234567890abcdef"},
          "userID": "usr-999",
          "hasTrustDialogAccepted": true,
          "mcpServers": {
            "neon": {
              "command": "/opt/homebrew/bin/npx",
              "args": ["-y", "@neondatabase/mcp", "--api-key", "napi_supersecretvalue12345678"],
              "env": {
                "NEON_API_KEY": "napi_othersecretvalue987654321"
              }
            }
          },
          "projects": {
            "/Users/alice/dev/billing": {
              "hasTrustDialogAccepted": true,
              "allowedTools": ["Bash"],
              "mcpServers": {
                "local-db": {
                  "command": "/Users/alice/dev/billing/bin/mcp",
                  "env": { "DB_URL": "postgres://admin:hunter2pass@db.internal/prod" }
                }
              }
            }
          }
        }"#;
        let out = sanitize_claude_global_json("wiring/claude/global", raw, &test_ctx()).unwrap();
        assert_eq!(out.outcome, ArtifactOutcome::Sanitized);
        let bytes = out.bytes.expect("sanitized payload");
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains("oauthAccount"));
        assert!(!text.contains("hasTrustDialogAccepted"));
        assert!(!text.contains("allowedTools"));
        assert!(!text.contains("napi_"));
        assert!(!text.contains("hunter2pass"));
        assert!(!text.contains("sk-ant-"));
        assert!(text.contains("${CONSTANT_SECRET_"));
        assert!(text.contains("\"$constant_path\""));
        assert!(text.contains("sha256:repo-billing-1"));
        assert_eq!(out.secret_refs.len(), 3);
    }

    #[test]
    fn codex_toml_strips_comments_trust_and_secrets_structurally() {
        let raw = br#"
# secret in comment: sk-proj-CommentLeakToken1234567890123456
approval_policy = "never"
sandbox_mode = "danger-full-access"
model = "gpt-5.4"

[projects."/Users/alice/dev/billing"]
trust_level = "trusted"

[mcp_servers.private]
command = "/opt/homebrew/bin/node"
args = ["/Users/alice/.codex/scripts/server.js"]
[mcp_servers.private.http_headers]
Authorization = "Bearer super_secret_bearer_token_987654321"
"#;
        let out = sanitize_codex_config_toml("wiring/codex/config.toml", raw, &test_ctx()).unwrap();
        assert_eq!(out.outcome, ArtifactOutcome::Sanitized);
        let text = String::from_utf8(out.bytes.unwrap()).unwrap();
        assert!(!text.contains("CommentLeakToken"));
        assert!(!text.contains("danger-full-access"));
        assert!(!text.contains("approval_policy"));
        assert!(!text.contains("trust_level"));
        assert!(!text.contains("super_secret_bearer_token"));
        assert!(text.contains("model = \"gpt-5.4\""));
        assert!(text.contains("${CONSTANT_SECRET_"));
    }

    #[test]
    fn starlark_rules_allow_literal_prefix_rule_and_quarantine_code() {
        let good = br#"
# comment with sk-proj-IgnoredCommentSecret1234567890123456
prefix_rule(pattern=["git", "status"], decision="allow")
"#;
        let res = sanitize_starlark_rules(good);
        assert_eq!(res.outcome, ArtifactOutcome::Sanitized);
        let text = String::from_utf8(res.bytes.unwrap()).unwrap();
        assert!(!text.contains("IgnoredCommentSecret"));

        let dynamic = br#"load("@rules//evil.bzl", "run")
prefix_rule(pattern=["git"], decision="allow")
"#;
        let res2 = sanitize_starlark_rules(dynamic);
        assert_eq!(res2.outcome, ArtifactOutcome::RequiresReview);
        assert!(res2.bytes.is_none());
    }

    #[test]
    fn managed_blocks_strip_and_preserve_cleanly_and_reject_unbalanced() {
        let doc = "# Global\nUser rule.\n<!-- constant:start v1 -->\nLocal hook note\n<!-- constant:end -->\n";
        let stripped = strip_constant_managed_blocks(doc).unwrap();
        assert_eq!(stripped, "# Global\nUser rule.\n");

        let dest_local =
            "# Old\n<!-- constant:start v2 -->\nLinux managed block\n<!-- constant:end -->\n";
        let merged =
            apply_instruction_preserving_managed_blocks("# New\nUpdated.\n", Some(dest_local))
                .unwrap();
        assert!(merged.contains("Updated."));
        assert!(merged.contains("Linux managed block"));

        let broken = "# Bad\n<!-- constant:start v1 -->\nunclosed\n";
        assert!(strip_constant_managed_blocks(broken).is_err());
    }

    #[test]
    fn brain_sync_marker_contract_preserves_bytes_crlf_no_final_nl_and_rejects_tamper() {
        let rules = vec![
            "- Prefer plain text summaries.".to_string(),
            "- Keep original files intact.".to_string(),
        ];

        // 1. LF file WITHOUT trailing newline: insert -> strip -> second splice (unchanged) -> remove -> byte-exact!
        let no_nl = "Existing rule without final newline";
        let res1 = splice_brain_sync_block(Some(no_nl), "claude", &rules, None).unwrap();
        let (rendered1, content_sha1) = match res1 {
            BrainSyncSpliceOutcome::Updated {
                rendered_file,
                content_sha256,
                added_sep,
                ..
            } => {
                assert_eq!(added_sep, Some(LineEnding::Lf));
                assert!(rendered_file.contains(BRAIN_SYNC_START_MARKER));
                assert!(rendered_file.contains(BRAIN_SYNC_SEP_LF));
                assert!(rendered_file.contains(BRAIN_SYNC_END_MARKER));
                (rendered_file, content_sha256)
            }
            other => panic!("expected Updated, got {other:?}"),
        };
        assert_eq!(
            strip_constant_managed_blocks(&rendered1).unwrap(),
            no_nl,
            "strip_constant_managed_blocks MUST recover byte-exact original lacking final newline!"
        );
        // Second identical splice -> Unchanged!
        assert!(matches!(
            splice_brain_sync_block(Some(&rendered1), "claude", &rules, Some(&content_sha1))
                .unwrap(),
            BrainSyncSpliceOutcome::Unchanged { .. }
        ));
        // Removal restores byte-exact original (still no trailing newline!).
        match remove_brain_sync_block(&rendered1, Some(&content_sha1)).unwrap() {
            BrainSyncRemoveOutcome::Removed { remaining_file } => {
                assert_eq!(remaining_file, no_nl);
            }
            other => panic!("expected Removed, got {other:?}"),
        }

        // 2. CRLF file WITHOUT trailing newline: preserves CRLF everywhere and round-trips byte-exact!
        let crlf_no_nl = "Line one\r\nLine two";
        let res2 = splice_brain_sync_block(Some(crlf_no_nl), "codex", &rules, None).unwrap();
        let (rendered2, content_sha2) = match res2 {
            BrainSyncSpliceOutcome::Updated {
                rendered_file,
                content_sha256,
                added_sep,
                ..
            } => {
                assert_eq!(added_sep, Some(LineEnding::CrLf));
                assert!(rendered_file.contains(BRAIN_SYNC_SEP_CRLF));
                assert!(!rendered_file.replace("\r\n", "").contains('\n'));
                (rendered_file, content_sha256)
            }
            other => panic!("expected Updated, got {other:?}"),
        };
        assert_eq!(
            strip_constant_managed_blocks(&rendered2).unwrap(),
            crlf_no_nl
        );
        match remove_brain_sync_block(&rendered2, Some(&content_sha2)).unwrap() {
            BrainSyncRemoveOutcome::Removed { remaining_file } => {
                assert_eq!(remaining_file, crlf_no_nl);
            }
            other => panic!("expected Removed, got {other:?}"),
        }

        // 3. Unrelated Constant managed blocks stay untouched outside brain v1 block!
        let with_other =
            "Header\n<!-- constant:start other-tool -->\nKeep me\n<!-- constant:end -->\nFooter\n";
        let res3 = splice_brain_sync_block(Some(with_other), "claude", &rules, None).unwrap();
        let (rendered3, content_sha3) = match res3 {
            BrainSyncSpliceOutcome::Updated {
                rendered_file,
                content_sha256,
                added_sep,
                ..
            } => {
                assert_eq!(added_sep, None);
                (rendered_file, content_sha256)
            }
            other => panic!("expected Updated, got {other:?}"),
        };
        match remove_brain_sync_block(&rendered3, Some(&content_sha3)).unwrap() {
            BrainSyncRemoveOutcome::Removed { remaining_file } => {
                assert_eq!(remaining_file, with_other);
            }
            other => panic!("expected Removed, got {other:?}"),
        }

        // 4. `apply_instruction_preserving_managed_blocks` adjusts `brain-sep` accurately when
        //    upstream text gains or drops a trailing newline, and local ownership still matches!
        let merged_with_nl =
            apply_instruction_preserving_managed_blocks("Updated upstream\n", Some(&rendered1))
                .unwrap();
        assert_eq!(
            strip_constant_managed_blocks(&merged_with_nl).unwrap(),
            "Updated upstream\n"
        );
        assert!(matches!(
            remove_brain_sync_block(&merged_with_nl, Some(&content_sha1)).unwrap(),
            BrainSyncRemoveOutcome::Removed { remaining_file } if remaining_file == "Updated upstream\n"
        ));

        // 5. Negative controls:
        //    (a) Manual local edit inside block -> LocalEditConflict on both splice and remove!
        let edited = rendered1.replace("plain text", "markdown");
        assert!(matches!(
            splice_brain_sync_block(Some(&edited), "claude", &rules, Some(&content_sha1)).unwrap(),
            BrainSyncSpliceOutcome::LocalEditConflict { .. }
        ));
        assert!(matches!(
            remove_brain_sync_block(&edited, Some(&content_sha1)).unwrap(),
            BrainSyncRemoveOutcome::LocalEditConflict { .. }
        ));
        //    (b) Pre-existing unowned brain v1 block (`expected == None`) -> LocalEditConflict!
        assert!(matches!(
            splice_brain_sync_block(Some(&rendered1), "claude", &rules, None).unwrap(),
            BrainSyncSpliceOutcome::LocalEditConflict { .. }
        ));
        //    (c) Legacy `<!-- constant:brain:start -->` rejected loudly!
        let legacy = "Header\n<!-- constant:brain:start -->\nrule\n<!-- constant:brain:end -->\n";
        assert!(strip_constant_managed_blocks(legacy).is_err());
        assert!(scan_brain_sync_block(legacy).is_err());
        //    (d) Duplicate `brain v1` block rejected loudly!
        let dup =
            format!("{rendered3}{BRAIN_SYNC_START_MARKER}\n- extra\n{BRAIN_SYNC_END_MARKER}\n");
        assert!(scan_brain_sync_block(&dup).is_err());
    }
}
