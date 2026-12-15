//! `constant init` + wiring inspection for `constant doctor`.
//!
//! One-command, idempotent, reversible ignition across Claude Code, Codex CLI,
//! Antigravity (`agy`), and OpenCode:
//! - Wires lean `constant mcp` server configuration atomically (preserving all
//!   existing user servers, settings, and comments).
//! - Installs Constant's built-in `SKILL.md` guide cleanly per runtime.
//! - Installs hash-stable, fail-closed autonomic lifecycle hooks pointing
//!   strictly to `constant hook <event> --harness <rt>` (so Codex's hash-pinned
//!   `/hooks` trust never invalidates when policy changes in `~/.constant/policy.json`).
//! - Initializes `~/.constant/policy.json` (`$0` default tier: compaction shield
//!   and doom-loop circuit breaker ON; `--guard-tests` flips fail-closed live
//!   test protection ON).
//! - Synchronizes the derived SQLite FTS5 index (`~/.constant/index.sqlite`).
//!
//! Every write is atomic (temp sibling + fsync + rename) and fully reversible
//! via `constant init --uninstall` without touching foreign user config.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::alembic::formats::{self, TmpCleanup, sync_parent_dir, tmp_sibling};
use crate::hook;
use crate::index;
use crate::integration;

const ALL_RUNTIMES: [&str; 4] = ["claude", "codex", "antigravity", "opencode"];
const CONSTANT_HOOK_PREFIX: &str = "constant hook ";

#[derive(Clone, Debug, Serialize)]
pub struct RuntimeWireReport {
    pub runtime: String,
    pub detected: bool,
    pub skill: String,
    pub mcp: String,
    pub hooks: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RuntimeDoctorWiring {
    pub runtime: String,
    pub skill_installed: bool,
    pub skill_outdated: bool,
    pub mcp_wired: bool,
    pub hooks_wired: bool,
    pub fail_closed_guard: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct WiringDoctorSummary {
    pub policy_path: String,
    pub policy_exists: bool,
    pub compaction_shield: bool,
    pub protect_tests: bool,
    pub doom_loop_breaker: bool,
    pub live_tamper_blocks_logged: usize,
    pub fts_index_exists: bool,
    pub fts_index_bytes: u64,
    pub runtimes: Vec<RuntimeDoctorWiring>,
}

// ---------------------------------------------------------------------------
// Path resolution (respects every isolated test env var)
// ---------------------------------------------------------------------------

fn home_dir() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .context("HOME is not set")
}

fn claude_settings_path() -> Result<PathBuf> {
    Ok(formats::claude_root()?.join("settings.json"))
}

fn claude_mcp_path() -> Result<PathBuf> {
    // Claude Code stores user-scope MCP servers in `~/.claude.json` (or under
    // `$CLAUDE_CONFIG_DIR/.claude.json` when overridden in isolated tests).
    if let Some(dir) = std::env::var_os("CLAUDE_CONFIG_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(dir).join(".claude.json"));
    }
    Ok(home_dir()?.join(".claude.json"))
}

fn codex_config_toml_path() -> Result<PathBuf> {
    Ok(formats::codex_root()?.join("config.toml"))
}

fn codex_hooks_path() -> Result<PathBuf> {
    Ok(formats::codex_root()?.join("hooks.json"))
}

fn agy_mcp_path() -> Result<PathBuf> {
    Ok(formats::gemini_root()?.join("config").join("mcp_config.json"))
}

fn agy_legacy_mcp_path() -> Result<PathBuf> {
    Ok(formats::antigravity_root()?.join("mcp_config.json"))
}

fn agy_hooks_path() -> Result<PathBuf> {
    Ok(formats::gemini_root()?.join("config").join("hooks.json"))
}

fn opencode_config_root() -> Result<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(xdg).join("opencode"));
    }
    Ok(home_dir()?.join(".config").join("opencode"))
}

fn opencode_json_path() -> Result<PathBuf> {
    Ok(opencode_config_root()?.join("opencode.json"))
}

fn skill_path_for(rt: &str) -> Result<PathBuf> {
    let dir = match rt {
        "claude" => formats::claude_root()?.join("skills"),
        "codex" => formats::codex_root()?.join("skills"),
        "opencode" => opencode_config_root()?.join("skills"),
        "antigravity" => formats::gemini_root()?.join("skills"),
        other => bail!("unknown runtime: {other}"),
    };
    Ok(dir.join("constant").join("SKILL.md"))
}

fn command_on_path(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return true;
        }
    }
    false
}

fn is_runtime_detected(rt: &str) -> bool {
    match rt {
        "claude" => {
            formats::claude_root().is_ok_and(|p| p.is_dir())
                || claude_mcp_path().is_ok_and(|p| p.is_file())
                || command_on_path("claude")
        }
        "codex" => {
            formats::codex_root().is_ok_and(|p| p.is_dir()) || command_on_path("codex")
        }
        "antigravity" => {
            formats::antigravity_root().is_ok_and(|p| p.is_dir())
                || agy_mcp_path().is_ok_and(|p| p.is_file())
                || agy_hooks_path().is_ok_and(|p| p.is_file())
                || command_on_path("agy")
        }
        "opencode" => {
            opencode_config_root().is_ok_and(|p| p.is_dir())
                || formats::opencode_data_root().is_ok_and(|p| p.is_dir())
                || command_on_path("opencode")
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Atomic file helpers
// ---------------------------------------------------------------------------

fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("could not create {}", parent.display()))?;
    }
    let tmp = tmp_sibling(path);
    let mut guard = TmpCleanup::new(&tmp);
    let mut file =
        File::create(&tmp).with_context(|| format!("could not write {}", tmp.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path).with_context(|| format!("could not replace {}", path.display()))?;
    guard.keep();
    sync_parent_dir(path);
    Ok(())
}

/// Strip JSONC (`//` line comments, `/* ... */` block comments, and trailing
/// commas before `}` or `]`) strictly outside double-quoted strings so valid
/// OpenCode / VS Code JSONC configs parse cleanly without crashing `init` (F-013b).
fn strip_jsonc(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut no_comments = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            no_comments.push(b);
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1;
                no_comments.push(bytes[i]);
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            no_comments.push(b);
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    no_comments.push(b'\n');
                }
                i += 1;
            }
            if i + 1 < bytes.len() {
                i += 2;
            }
            continue;
        }
        no_comments.push(b);
        i += 1;
    }

    // Second pass: drop trailing commas immediately preceding `}` or `]` outside strings.
    let mut out = Vec::with_capacity(no_comments.len());
    let mut j = 0;
    in_str = false;
    while j < no_comments.len() {
        let b = no_comments[j];
        if in_str {
            out.push(b);
            if b == b'\\' && j + 1 < no_comments.len() {
                j += 1;
                out.push(no_comments[j]);
            } else if b == b'"' {
                in_str = false;
            }
            j += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push(b);
            j += 1;
            continue;
        }
        if b == b',' {
            let mut k = j + 1;
            while k < no_comments.len() && no_comments[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < no_comments.len() && (no_comments[k] == b'}' || no_comments[k] == b']') {
                j += 1;
                continue;
            }
        }
        out.push(b);
        j += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn read_json_object(path: &Path) -> Result<Map<String, Value>> {
    if !path.exists() {
        return Ok(Map::new());
    }
    let text = fs::read_to_string(path)
        .with_context(|| format!("could not read {}", path.display()))?;
    if text.trim().is_empty() {
        return Ok(Map::new());
    }
    let val: Value = serde_json::from_str(&text)
        .or_else(|_| serde_json::from_str(&strip_jsonc(&text)))
        .with_context(|| format!("{} is not valid JSON/JSONC", path.display()))?;
    match val {
        Value::Object(map) => Ok(map),
        _ => bail!("expected top-level JSON object in {}", path.display()),
    }
}

fn write_json_object_atomic(path: &Path, obj: &Map<String, Value>) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(&Value::Object(obj.clone()))?;
    bytes.push(b'\n');
    write_bytes_atomic(path, &bytes)
}

// ---------------------------------------------------------------------------
// Skill wiring (reusing constant's ownership marker)
// ---------------------------------------------------------------------------

fn wire_skill(rt: &str, uninstall: bool, dry_run: bool) -> Result<String> {
    let path = skill_path_for(rt)?;
    let existing = fs::read_to_string(&path).ok();
    let is_ours = existing
        .as_deref()
        .is_some_and(|t| t.starts_with("---\nname: constant\n"));

    if uninstall {
        if existing.is_none() {
            return Ok("not installed".to_string());
        }
        if !is_ours {
            return Ok("skipped (foreign skill)".to_string());
        }
        if !dry_run {
            fs::remove_file(&path)?;
            if let Some(dir) = path.parent() {
                let _ = fs::remove_dir(dir);
            }
        }
        return Ok(if dry_run { "would remove" } else { "removed" }.to_string());
    }

    if existing.as_deref() == Some(integration::SKILL) {
        return Ok("already current".to_string());
    }
    if existing.is_some() && !is_ours {
        return Ok("skipped (foreign skill)".to_string());
    }
    if !dry_run {
        write_bytes_atomic(&path, integration::SKILL.as_bytes())?;
    }
    Ok(if dry_run {
        if existing.is_some() {
            "would update"
        } else {
            "would install"
        }
    } else if existing.is_some() {
        "updated"
    } else {
        "installed"
    }
    .to_string())
}

// ---------------------------------------------------------------------------
// MCP wiring (Claude JSON, Codex TOML, Antigravity JSON, OpenCode JSON)
// ---------------------------------------------------------------------------

fn is_constant_mcp_entry(val: &Value) -> bool {
    if let Some(cmd) = val.get("command").and_then(Value::as_str) {
        return cmd == "constant" || cmd.ends_with("/constant");
    }
    if let Some(arr) = val.get("command").and_then(Value::as_array) {
        return arr
            .first()
            .and_then(Value::as_str)
            .is_some_and(|c| c == "constant" || c.ends_with("/constant"));
    }
    false
}

fn wire_json_mcp(
    path: &Path,
    parent_key: &str,
    entry: Value,
    uninstall: bool,
    dry_run: bool,
) -> Result<String> {
    if uninstall && !path.exists() {
        return Ok("not configured".to_string());
    }
    let mut root = read_json_object(path)?;
    let servers = root
        .entry(parent_key.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(map) = servers.as_object_mut() else {
        bail!("`{parent_key}` in {} is not a JSON object", path.display());
    };

    if uninstall {
        match map.get("constant") {
            None => return Ok("not configured".to_string()),
            Some(v) if !is_constant_mcp_entry(v) => {
                return Ok("skipped (foreign `constant` server)".to_string());
            }
            Some(_) => {
                if !dry_run {
                    map.remove("constant");
                    write_json_object_atomic(path, &root)?;
                }
                return Ok(if dry_run { "would remove" } else { "removed" }.to_string());
            }
        }
    }

    if let Some(existing) = map.get("constant") {
        if existing == &entry {
            return Ok("already wired".to_string());
        }
        if !is_constant_mcp_entry(existing) {
            return Ok("skipped (foreign `constant` server)".to_string());
        }
    }
    if !dry_run {
        map.insert("constant".to_string(), entry);
        write_json_object_atomic(path, &root)?;
    }
    Ok(if dry_run { "would wire" } else { "wired" }.to_string())
}

/// Line-preserving TOML editor for `~/.codex/config.toml` that manages
/// `[mcp_servers.constant]` (and ensures `hooks = true` under `[features]`)
/// without disturbing user comments, formatting, or unrelated sections.
fn wire_codex_toml(path: &Path, enable_hooks_flag: bool, uninstall: bool, dry_run: bool) -> Result<String> {
    if uninstall && !path.exists() {
        return Ok("not configured".to_string());
    }
    let existing = if path.exists() {
        fs::read_to_string(path).with_context(|| format!("could not read {}", path.display()))?
    } else {
        String::new()
    };

    let (updated, status) = edit_codex_toml(&existing, enable_hooks_flag, uninstall);
    if !dry_run && updated != existing {
        write_bytes_atomic(path, updated.as_bytes())?;
    }
    Ok(if dry_run {
        match status {
            "wired" => "would wire",
            "removed" => "would remove",
            other => other,
        }
    } else {
        status
    }
    .to_string())
}

/// Strip trailing `# ...` TOML comment outside quoted strings so table headers
/// with inline comments like `[features] # experimental` or
/// `[projects."/foo"] # note` are recognized accurately (F-013a).
fn strip_toml_inline_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' => return line[..i].trim(),
                _ => {}
            }
        }
        i += 1;
    }
    line.trim()
}

/// Parse a TOML `[table]` or `[[array_of_tables]]` header, normalizing internal
/// whitespace (`[ features ]` -> `[features]`) while rejecting inline array
/// literals like `[1, 2]` or `["a", "b"]`.
fn toml_table_header(line: &str) -> Option<String> {
    let clean = strip_toml_inline_comment(line);
    if !clean.starts_with('[') || !clean.ends_with(']') || clean.len() < 3 {
        return None;
    }
    let (is_array_table, inner) = if clean.starts_with("[[") && clean.ends_with("]]") && clean.len() >= 5 {
        (true, clean[2..clean.len() - 2].trim())
    } else {
        (false, clean[1..clean.len() - 1].trim())
    };
    if inner.is_empty() {
        return None;
    }
    // Reject array literals (`[1, 2]`, `["a", "b"]`) and key=val expressions.
    let mut in_dq = false;
    let mut in_sq = false;
    let mut prev_esc = false;
    for ch in inner.chars() {
        if prev_esc {
            prev_esc = false;
            continue;
        }
        if in_dq {
            if ch == '\\' {
                prev_esc = true;
            } else if ch == '"' {
                in_dq = false;
            }
            continue;
        }
        if in_sq {
            if ch == '\'' {
                in_sq = false;
            }
            continue;
        }
        match ch {
            '"' => in_dq = true,
            '\'' => in_sq = true,
            ',' | '=' | '[' | ']' => return None,
            _ => {}
        }
    }
    if in_dq || in_sq {
        return None;
    }
    // Normalize bare-key whitespace around dots (`mcp_servers . constant` -> `mcp_servers.constant`).
    let normalized: String = inner
        .split('.')
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(".");
    if is_array_table {
        Some(format!("[[{normalized}]]"))
    } else {
        Some(format!("[{normalized}]"))
    }
}

/// Advance TOML triple-quoted multiline string state (`"""` or `'''`) across a
/// single line without falsely toggling on triple quotes embedded inside
/// single-line strings (e.g. `prompt = '"""'`).
fn next_toml_multiline_state(line: &str, mut state: Option<&'static str>) -> Option<&'static str> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_single_dq = false;
    let mut in_single_sq = false;
    while i < bytes.len() {
        if let Some(delim) = state {
            if delim == "\"\"\"" && bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if line[i..].starts_with(delim) {
                state = None;
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }
        if in_single_dq {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_single_dq = false;
            }
            i += 1;
            continue;
        }
        if in_single_sq {
            if bytes[i] == b'\'' {
                in_single_sq = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'#' {
            break;
        }
        if line[i..].starts_with("\"\"\"") {
            state = Some("\"\"\"");
            i += 3;
            continue;
        }
        if line[i..].starts_with("'''") {
            state = Some("'''");
            i += 3;
            continue;
        }
        if bytes[i] == b'"' {
            in_single_dq = true;
        } else if bytes[i] == b'\'' {
            in_single_sq = true;
        }
        i += 1;
    }
    state
}

/// Returns true if a TOML line inside `[features]` sets the `hooks` key.
fn is_hooks_kv_line(line: &str) -> bool {
    let clean = strip_toml_inline_comment(line);
    let Some((k, _)) = clean.split_once('=') else {
        return false;
    };
    k.trim() == "hooks"
}

pub(crate) fn edit_codex_toml(
    raw: &str,
    enable_hooks_flag: bool,
    uninstall: bool,
) -> (String, &'static str) {
    let lines: Vec<&str> = raw.lines().collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 8);

    // Strip any existing Constant-owned `[mcp_servers.constant]` block cleanly
    // while honoring inline `# comments` on headers and triple-quoted strings (F-013a).
    let mut had_constant_section = false;
    let mut in_constant_section = false;
    let mut had_features_section = false;
    let mut has_hooks_feature = false;
    let mut in_features = false;
    let mut in_multiline: Option<&'static str> = None;

    for line in &lines {
        if in_multiline.is_some() {
            if !in_constant_section {
                out.push((*line).to_string());
            }
            in_multiline = next_toml_multiline_state(line, in_multiline);
            continue;
        }

        if let Some(header) = toml_table_header(line) {
            in_constant_section = header == "[mcp_servers.constant]";
            if in_constant_section {
                had_constant_section = true;
                in_features = false;
                continue;
            }
            if header == "[features]" {
                had_features_section = true;
                in_features = true;
            } else {
                in_features = false;
            }
        }

        // Advance multiline string tracker (`"""` or `'''`) safely outside quotes.
        in_multiline = next_toml_multiline_state(line, None);

        if in_constant_section {
            continue;
        }
        if in_features && is_hooks_kv_line(line) {
            has_hooks_feature = true;
            if enable_hooks_flag && !uninstall {
                let rhs = strip_toml_inline_comment(line)
                    .split_once('=')
                    .map(|(_, v)| v.trim())
                    .unwrap_or("");
                if rhs != "true" {
                    out.push("hooks = true".to_string());
                    continue;
                }
            }
        }
        out.push((*line).to_string());
    }

    if uninstall {
        if !had_constant_section {
            return (raw.to_string(), "not configured");
        }
        while out.last().is_some_and(|l| l.trim().is_empty()) {
            out.pop();
        }
        let mut s = out.join("\n");
        if !s.is_empty() {
            s.push('\n');
        }
        return (s, "removed");
    }

    // Ensure `[features] hooks = true` when wiring Codex hooks, inserting directly
    // beneath an existing `[features]` header (even with inline `# comment`!) instead
    // of ever emitting an invalid duplicate `[features]` table (F-013a).
    if enable_hooks_flag && !has_hooks_feature {
        if had_features_section {
            if let Some(pos) = out.iter().position(|l| toml_table_header(l).as_deref() == Some("[features]")) {
                out.insert(pos + 1, "hooks = true".to_string());
            }
        } else {
            if !out.is_empty() && !out.last().unwrap().trim().is_empty() {
                out.push(String::new());
            }
            out.push("[features]".to_string());
            out.push("hooks = true".to_string());
        }
    }

    // Append canonical `[mcp_servers.constant]` block.
    if !out.is_empty() && !out.last().unwrap().trim().is_empty() {
        out.push(String::new());
    }
    out.push("[mcp_servers.constant]".to_string());
    out.push("command = \"constant\"".to_string());
    out.push("args = [\"mcp\"]".to_string());

    let mut result = out.join("\n");
    result.push('\n');

    if had_constant_section && result == raw {
        (result, "already wired")
    } else {
        (result, "wired")
    }
}

// ---------------------------------------------------------------------------
// Hash-stable autonomic hook wiring (Claude Code, Codex CLI, Antigravity agy)
// ---------------------------------------------------------------------------

fn is_constant_hook_group(group: &Value) -> bool {
    let Some(hooks) = group.get("hooks").and_then(Value::as_array) else {
        return false;
    };
    !hooks.is_empty()
        && hooks.iter().all(|h| {
            h.get("command")
                .and_then(Value::as_str)
                .is_some_and(|c| c.starts_with(CONSTANT_HOOK_PREFIX))
        })
}

fn claude_or_codex_hook_groups(harness: &str) -> Vec<(&'static str, Value)> {
    let edit_matcher = if harness == "codex" {
        "Read|Edit|Write|apply_patch|Bash|exec_command|shell|shell_command"
    } else {
        "Read|Edit|Write|MultiEdit|NotebookEdit|Bash"
    };
    let post_edit_matcher = if harness == "codex" {
        "Edit|Write|apply_patch|Bash|exec_command|shell|shell_command"
    } else {
        "Edit|Write|MultiEdit|Bash"
    };
    vec![
        (
            "PreCompact",
            json!({
                "hooks": [{
                    "type": "command",
                    "command": format!("constant hook pre-compact --harness {harness}"),
                    "timeout": 15,
                    "statusMessage": "Constant: sealing pre-compaction Dry Master"
                }]
            }),
        ),
        (
            "SessionStart",
            json!({
                "matcher": "compact",
                "hooks": [{
                    "type": "command",
                    "command": format!("constant hook session-start-compact --harness {harness}"),
                    "timeout": 10,
                    "statusMessage": "Constant: restoring compiled triage spine"
                }]
            }),
        ),
        (
            "PreToolUse",
            json!({
                "matcher": edit_matcher,
                "hooks": [{
                    "type": "command",
                    "command": format!("constant hook pre-tool-use --harness {harness}"),
                    "timeout": 10,
                    "onFailure": "block",
                    "statusMessage": "Constant: test-integrity guard"
                }]
            }),
        ),
        (
            "PostToolUse",
            json!({
                "matcher": post_edit_matcher,
                "hooks": [{
                    "type": "command",
                    "command": format!("constant hook post-tool-use --harness {harness}"),
                    "timeout": 5
                }]
            }),
        ),
        (
            "PostToolUseFailure",
            json!({
                "hooks": [{
                    "type": "command",
                    "command": format!("constant hook post-tool-failure --harness {harness}"),
                    "timeout": 10
                }]
            }),
        ),
        (
            "UserPromptSubmit",
            json!({
                "hooks": [{
                    "type": "command",
                    "command": format!("constant hook user-prompt-submit --harness {harness}"),
                    "timeout": 5
                }]
            }),
        ),
        (
            "Stop",
            json!({
                "hooks": [{
                    "type": "command",
                    "command": format!("constant hook stop --harness {harness}"),
                    "timeout": 10
                }]
            }),
        ),
    ]
}

fn wire_claude_or_codex_hooks(
    path: &Path,
    harness: &str,
    uninstall: bool,
    dry_run: bool,
) -> Result<String> {
    if uninstall && !path.exists() {
        return Ok("not installed".to_string());
    }
    let mut root = read_json_object(path)?;
    let before = serde_json::to_string(&root)?;

    let desired = claude_or_codex_hook_groups(harness);
    if uninstall {
        if let Some(hooks_obj) = root.get_mut("hooks").and_then(Value::as_object_mut) {
            for (event, _) in &desired {
                if let Some(arr) = hooks_obj.get_mut(*event).and_then(Value::as_array_mut) {
                    arr.retain(|g| !is_constant_hook_group(g));
                }
                if hooks_obj
                    .get(*event)
                    .and_then(Value::as_array)
                    .is_some_and(Vec::is_empty)
                {
                    hooks_obj.remove(*event);
                }
            }
        }
        let after = serde_json::to_string(&root)?;
        if before == after {
            return Ok("not installed".to_string());
        }
        if !dry_run {
            write_json_object_atomic(path, &root)?;
        }
        return Ok(if dry_run { "would remove" } else { "removed" }.to_string());
    }

    let hooks_val = root
        .entry("hooks".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(hooks_obj) = hooks_val.as_object_mut() else {
        bail!("`hooks` in {} is not a JSON object", path.display());
    };

    for (event, group) in desired {
        let entry = hooks_obj
            .entry(event.to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        let Some(arr) = entry.as_array_mut() else {
            bail!("`hooks.{event}` in {} is not an array", path.display());
        };
        // Remove previous Constant-owned entries first so re-running is strictly
        // idempotent while keeping every foreign user hook intact.
        arr.retain(|g| !is_constant_hook_group(g));
        arr.push(group);
    }

    let after = serde_json::to_string(&root)?;
    if before == after {
        return Ok("already wired".to_string());
    }
    if !dry_run {
        write_json_object_atomic(path, &root)?;
    }
    Ok(if dry_run { "would wire (7 events)" } else { "wired (7 events)" }.to_string())
}

fn agy_hook_entry() -> Value {
    json!({
        "enabled": true,
        "SessionStart": [
            {
                "type": "command",
                "command": "constant hook session-start-compact --harness agy",
                "timeout": 10
            }
        ],
        "PreToolUse": [
            {
                "matcher": "read_file|view_file|edit_file|write_file|write_to_file|create_file|delete_file|replace_file_content|multi_replace_file_content|run_command",
                "hooks": [
                    {
                        "type": "command",
                        "command": "constant hook pre-tool-use --harness agy",
                        "timeout": 10
                    }
                ]
            }
        ],
        "PostToolUse": [
            {
                "matcher": "*",
                "hooks": [
                    {
                        "type": "command",
                        "command": "constant hook post-tool-use --harness agy",
                        "timeout": 10
                    }
                ]
            }
        ],
        "PreInvocation": [
            {
                "type": "command",
                "command": "constant hook pre-invocation --harness agy",
                "timeout": 10
            }
        ],
        "PostInvocation": [
            {
                "type": "command",
                "command": "constant hook post-invocation --harness agy",
                "timeout": 10
            }
        ],
        "Stop": [
            {
                "type": "command",
                "command": "constant hook stop --harness agy",
                "timeout": 10
            }
        ]
    })
}

fn wire_agy_hooks(path: &Path, uninstall: bool, dry_run: bool) -> Result<String> {
    if uninstall && !path.exists() {
        return Ok("not installed".to_string());
    }
    let mut root = read_json_object(path)?;
    if uninstall {
        if !root.contains_key("constant") {
            return Ok("not installed".to_string());
        }
        if !dry_run {
            root.remove("constant");
            write_json_object_atomic(path, &root)?;
        }
        return Ok(if dry_run { "would remove" } else { "removed" }.to_string());
    }

    let desired = agy_hook_entry();
    if root.get("constant") == Some(&desired) {
        return Ok("already wired".to_string());
    }
    if !dry_run {
        root.insert("constant".to_string(), desired);
        write_json_object_atomic(path, &root)?;
    }
    Ok(if dry_run { "would wire (6 events)" } else { "wired (6 events)" }.to_string())
}

// ---------------------------------------------------------------------------
// Doctor inspection helper (surfaced inside `constant doctor [--json]`)
// ---------------------------------------------------------------------------

/// Returns true when a Codex `config.toml` defines a real (non-commented,
/// non-multiline-string) `[mcp_servers.constant]` table header.
fn has_codex_constant_mcp(raw: &str) -> bool {
    let mut in_multiline: Option<&'static str> = None;
    for line in raw.lines() {
        if in_multiline.is_some() {
            in_multiline = next_toml_multiline_state(line, in_multiline);
            continue;
        }
        if toml_table_header(line).as_deref() == Some("[mcp_servers.constant]") {
            return true;
        }
        in_multiline = next_toml_multiline_state(line, None);
    }
    false
}

pub fn inspect_wiring() -> WiringDoctorSummary {
    let policy_path_buf = hook::policy_path().ok();
    let policy_exists = policy_path_buf.as_ref().is_some_and(|p| p.is_file());
    let policy = hook::load_global_policy();

    let (fts_index_exists, fts_index_bytes) = index::index_db_path()
        .ok()
        .and_then(|p| fs::metadata(p).ok())
        .map(|m| (true, m.len()))
        .unwrap_or((false, 0));

    let live_tamper_blocks_logged = hook::recent_tamper_blocks(10_000).len();

    let mut runtimes = Vec::new();
    for rt in ALL_RUNTIMES {
        let skill_text = skill_path_for(rt)
            .ok()
            .and_then(|p| fs::read_to_string(p).ok());
        let skill_installed = skill_text
            .as_deref()
            .is_some_and(|t| t.starts_with("---\nname: constant\n"));
        let skill_outdated = skill_installed
            && skill_text.as_deref() != Some(integration::SKILL);

        let (mcp_wired, hooks_wired, fail_closed_guard) = match rt {
            "claude" => {
                let mcp = claude_mcp_path()
                    .ok()
                    .and_then(|p| read_json_object(&p).ok())
                    .and_then(|m| m.get("mcpServers").and_then(|s| s.get("constant")).cloned())
                    .is_some_and(|v| is_constant_mcp_entry(&v));
                let (h, fc) = inspect_claude_or_codex_hooks(&claude_settings_path().ok());
                (mcp, h, fc)
            }
            "codex" => {
                let mcp = codex_config_toml_path()
                    .ok()
                    .and_then(|p| fs::read_to_string(p).ok())
                    .is_some_and(|t| has_codex_constant_mcp(&t));
                let (h, fc) = inspect_claude_or_codex_hooks(&codex_hooks_path().ok());
                (mcp, h, fc)
            }
            "antigravity" => {
                let has_mcp = |p: Result<PathBuf>| {
                    p.ok()
                        .and_then(|path| read_json_object(&path).ok())
                        .and_then(|m| m.get("mcpServers").and_then(|s| s.get("constant")).cloned())
                        .is_some_and(|v| is_constant_mcp_entry(&v))
                };
                let mcp = has_mcp(agy_mcp_path()) || has_mcp(agy_legacy_mcp_path());
                let h = agy_hooks_path()
                    .ok()
                    .and_then(|p| read_json_object(&p).ok())
                    .is_some_and(|m| m.contains_key("constant"));
                (mcp, h, h)
            }
            "opencode" => {
                let mcp = opencode_json_path()
                    .ok()
                    .and_then(|p| read_json_object(&p).ok())
                    .and_then(|m| m.get("mcp").and_then(|s| s.get("constant")).cloned())
                    .is_some_and(|v| is_constant_mcp_entry(&v));
                (mcp, false, false)
            }
            _ => (false, false, false),
        };

        runtimes.push(RuntimeDoctorWiring {
            runtime: rt.to_string(),
            skill_installed,
            skill_outdated,
            mcp_wired,
            hooks_wired,
            fail_closed_guard,
        });
    }

    WiringDoctorSummary {
        policy_path: policy_path_buf
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        policy_exists,
        compaction_shield: policy.compaction_shield,
        protect_tests: policy.protect_tests,
        doom_loop_breaker: policy.doom_loop_breaker,
        live_tamper_blocks_logged,
        fts_index_exists,
        fts_index_bytes,
        runtimes,
    }
}

fn inspect_claude_or_codex_hooks(path: &Option<PathBuf>) -> (bool, bool) {
    let Some(p) = path else {
        return (false, false);
    };
    let Ok(root) = read_json_object(p) else {
        return (false, false);
    };
    let Some(hooks) = root.get("hooks").and_then(Value::as_object) else {
        return (false, false);
    };
    let has_pre_compact = hooks
        .get("PreCompact")
        .and_then(Value::as_array)
        .is_some_and(|a| a.iter().any(is_constant_hook_group));
    let fail_closed = hooks
        .get("PreToolUse")
        .and_then(Value::as_array)
        .is_some_and(|a| {
            a.iter().filter(|g| is_constant_hook_group(g)).any(|g| {
                g.get("hooks")
                    .and_then(Value::as_array)
                    .is_some_and(|hs| {
                        hs.iter()
                            .any(|h| h.get("onFailure").and_then(Value::as_str) == Some("block"))
                    })
            })
        });
    (has_pre_compact, fail_closed)
}

// ---------------------------------------------------------------------------
// CLI Entrypoint: `constant init`
// ---------------------------------------------------------------------------

pub fn run(rest: &[String]) -> Result<()> {
    if rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        print_help();
        return Ok(());
    }

    let mut explicit_runtimes: Option<Vec<String>> = None;
    let mut guard_tests = false;
    let mut no_hooks = false;
    let mut no_mcp = false;
    let mut no_skills = false;
    let mut no_index = false;
    let mut dry_run = false;
    let mut uninstall = false;
    let mut json_out = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--runtimes" | "--to" => {
                let raw = rest
                    .get(i + 1)
                    .filter(|v| !v.starts_with("--"))
                    .context("--runtimes requires claude,codex,antigravity,opencode or all")?;
                let mut parsed = Vec::new();
                for part in raw.split(',') {
                    match part.trim().to_ascii_lowercase().as_str() {
                        "all" => {
                            parsed = ALL_RUNTIMES.iter().map(|s| s.to_string()).collect();
                            break;
                        }
                        "claude" => parsed.push("claude".to_string()),
                        "codex" => parsed.push("codex".to_string()),
                        "antigravity" | "agy" => parsed.push("antigravity".to_string()),
                        "opencode" => parsed.push("opencode".to_string()),
                        "" => {}
                        other => bail!(
                            "unknown runtime `{other}` (expected claude, codex, antigravity/agy, opencode, or all)"
                        ),
                    }
                }
                explicit_runtimes = Some(parsed);
                i += 2;
            }
            "--guard-tests" | "--protect-tests" => {
                guard_tests = true;
                i += 1;
            }
            "--no-hooks" => {
                no_hooks = true;
                i += 1;
            }
            "--no-mcp" => {
                no_mcp = true;
                i += 1;
            }
            "--no-skills" => {
                no_skills = true;
                i += 1;
            }
            "--no-index" => {
                no_index = true;
                i += 1;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--uninstall" => {
                uninstall = true;
                i += 1;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other => bail!("unknown flag for `constant init`: {other}"),
        }
    }

    let targets: Vec<String> = match explicit_runtimes {
        Some(list) if !list.is_empty() => list,
        _ => ALL_RUNTIMES
            .iter()
            .filter(|rt| is_runtime_detected(rt))
            .map(|s| s.to_string())
            .collect(),
    };

    // Initialize or update `~/.constant/policy.json` (only on install, never deleting user policy on uninstall).
    let mut policy = hook::load_global_policy();
    let policy_existed = hook::policy_path().is_ok_and(|p| p.is_file());
    let mut policy_status = "unchanged";
    if !uninstall {
        if guard_tests && !policy.protect_tests {
            policy.protect_tests = true;
            if !dry_run {
                let _ = hook::save_global_policy(&policy)?;
            }
            policy_status = if dry_run {
                "would enable protect_tests"
            } else {
                "updated (protect_tests=ON)"
            };
        } else if !policy_existed {
            if !dry_run {
                let _ = hook::save_global_policy(&policy)?;
            }
            policy_status = if dry_run { "would create" } else { "created" };
        }
    }

    let mut reports = Vec::new();
    for rt in &targets {
        let detected = is_runtime_detected(rt);
        let skill_res = if no_skills {
            "skipped (--no-skills)".to_string()
        } else {
            wire_skill(rt, uninstall, dry_run)?
        };

        let mcp_res = if no_mcp {
            "skipped (--no-mcp)".to_string()
        } else {
            match rt.as_str() {
                "claude" => wire_json_mcp(
                    &claude_mcp_path()?,
                    "mcpServers",
                    json!({
                        "type": "stdio",
                        "command": "constant",
                        "args": ["mcp"],
                        "env": {}
                    }),
                    uninstall,
                    dry_run,
                )?,
                "codex" => wire_codex_toml(
                    &codex_config_toml_path()?,
                    !no_hooks,
                    uninstall,
                    dry_run,
                )?,
                "antigravity" => {
                    let res = wire_json_mcp(
                        &agy_mcp_path()?,
                        "mcpServers",
                        json!({
                            "command": "constant",
                            "args": ["mcp"]
                        }),
                        uninstall,
                        dry_run,
                    )?;
                    if uninstall
                        && let Ok(legacy) = agy_legacy_mcp_path()
                        && legacy.is_file()
                    {
                        let _ = wire_json_mcp(
                            &legacy,
                            "mcpServers",
                            json!({
                                "command": "constant",
                                "args": ["mcp"]
                            }),
                            true,
                            dry_run,
                        );
                    }
                    res
                }
                "opencode" => wire_json_mcp(
                    &opencode_json_path()?,
                    "mcp",
                    json!({
                        "type": "local",
                        "command": ["constant", "mcp"]
                    }),
                    uninstall,
                    dry_run,
                )?,
                _ => "skipped".to_string(),
            }
        };

        let (hooks_res, next_step) = if no_hooks {
            ("skipped (--no-hooks)".to_string(), None)
        } else {
            match rt.as_str() {
                "claude" => (
                    wire_claude_or_codex_hooks(&claude_settings_path()?, "claude", uninstall, dry_run)?,
                    None,
                ),
                "codex" => {
                    let res = wire_claude_or_codex_hooks(
                        &codex_hooks_path()?,
                        "codex",
                        uninstall,
                        dry_run,
                    )?;
                    let note = if !uninstall && res.contains("wired") {
                        Some("Approve Constant's hash-stable hooks once via `/hooks` inside Codex".to_string())
                    } else {
                        None
                    };
                    (res, note)
                }
                "antigravity" => (
                    wire_agy_hooks(&agy_hooks_path()?, uninstall, dry_run)?,
                    None,
                ),
                "opencode" => (
                    "not applicable (MCP + skill wired)".to_string(),
                    None,
                ),
                _ => ("skipped".to_string(), None),
            }
        };

        reports.push(RuntimeWireReport {
            runtime: rt.clone(),
            detected,
            skill: skill_res,
            mcp: mcp_res,
            hooks: hooks_res,
            next_step,
        });
    }

    let index_stats = if !uninstall && !dry_run && !no_index {
        index::sync_index(false).ok()
    } else {
        None
    };

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "action": if uninstall { "uninstall" } else { "init" },
                "dry_run": dry_run,
                "policy": {
                    "path": hook::policy_path().ok().map(|p| p.display().to_string()),
                    "status": policy_status,
                    "effective": policy,
                },
                "runtimes": reports,
                "fts_index": index_stats,
            }))?
        );
        return Ok(());
    }

    let verb = if uninstall {
        if dry_run { "constant init --uninstall --dry-run" } else { "constant init --uninstall" }
    } else if dry_run {
        "constant init --dry-run"
    } else {
        "constant init"
    };
    println!("{verb}");
    if !uninstall {
        println!(
            "  policy      : {policy_status} (compaction_shield={}, protect_tests={}, doom_loop_breaker={})",
            if policy.compaction_shield { "ON" } else { "off" },
            if policy.protect_tests { "ON" } else { "off" },
            if policy.doom_loop_breaker { "ON" } else { "off" }
        );
    }
    if reports.is_empty() {
        println!("  runtimes    : none auto-detected (pass `--runtimes claude,codex,antigravity,opencode` or `--runtimes all`)");
    } else {
        for r in &reports {
            println!(
                "  {:<11} : skill={} · mcp={} · hooks={}",
                r.runtime, r.skill, r.mcp, r.hooks
            );
            if let Some(note) = &r.next_step {
                println!("                -> {note}");
            }
        }
    }
    if let Some(st) = &index_stats {
        println!(
            "  fts5 index  : {} volume(s), {} entries synced in {}ms",
            st.volumes_indexed, st.total_entries, st.elapsed_ms
        );
    }
    if !uninstall && !dry_run && !policy.protect_tests {
        println!("\nTip: enable fail-closed live test protection anytime with `constant policy --protect-tests on`.");
    }
    Ok(())
}

fn print_help() {
    println!(
        "\
constant init \u{2014} one-command agentic ignition across Claude Code, Codex, Antigravity, and OpenCode

USAGE
  constant init [--runtimes claude,codex,antigravity,opencode|all]
                [--guard-tests] [--no-hooks] [--no-mcp] [--no-skills] [--no-index]
                [--dry-run] [--uninstall] [--json]

WHAT IT WIRES (ATOMIC, IDEMPOTENT, REVERSIBLE)
  - Installs Constant's SKILL.md guide per runtime
  - Wires lean `constant mcp` server into each runtime's native config
  - Installs hash-stable autonomic lifecycle hooks (`PreCompact`, `SessionStart[compact]`,
    fail-closed `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `UserPromptSubmit`, `Stop`)
  - Creates `~/.constant/policy.json` ($0 API cost default: compaction shield + loop breaker ON)
  - Syncs the local SQLite FTS5 index (`~/.constant/index.sqlite`)

EXAMPLES
  constant init --dry-run
  constant init --guard-tests
  constant init --runtimes all --json
  constant init --uninstall
"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codex_toml_editor_preserves_comments_and_is_idempotent() {
        let initial = "# User custom header\nmodel = \"gpt-5.4\"\n\n[projects.\"/tmp/demo\"]\ntrust_level = \"trusted\"\n";
        let (first, st1) = edit_codex_toml(initial, true, false);
        assert_eq!(st1, "wired");
        assert!(first.contains("# User custom header"));
        assert!(first.contains("[features]\nhooks = true"));
        assert!(first.contains("[mcp_servers.constant]\ncommand = \"constant\"\nargs = [\"mcp\"]"));

        // Running a second time is strictly idempotent
        let (second, st2) = edit_codex_toml(&first, true, false);
        assert_eq!(st2, "already wired");
        assert_eq!(first, second);

        // Uninstall removes ONLY `[mcp_servers.constant]` and keeps user comments & projects
        let (removed, st3) = edit_codex_toml(&second, true, true);
        assert_eq!(st3, "removed");
        assert!(removed.contains("# User custom header"));
        assert!(removed.contains("[projects.\"/tmp/demo\"]"));
        assert!(!removed.contains("[mcp_servers.constant]"));
    }

    #[test]
    fn codex_toml_editor_handles_spaced_headers_arrays_and_inline_triple_quotes() {
        let raw = "prompt = '\"\"\"'\nitems = [\n  [1, 2]\n]\n\n[ features ] # user comment\nhooks = false\n";
        let (edited, status) = edit_codex_toml(raw, true, false);
        assert_eq!(status, "wired");
        assert!(edited.contains("prompt = '\"\"\"'"));
        assert!(edited.contains("[1, 2]"));
        assert!(edited.contains("hooks = true"));
        // Must NOT create a duplicate [features] table
        assert_eq!(edited.matches("features").count(), 1, "{edited}");
    }

    #[test]
    fn has_codex_constant_mcp_ignores_comments_and_multiline_strings() {
        let commented = "# [mcp_servers.constant]\n# command = \"constant\"\n";
        assert!(!has_codex_constant_mcp(commented));

        let in_string = "note = \"\"\"\n[mcp_servers.constant]\ncommand = \"constant\"\n\"\"\"\n";
        assert!(!has_codex_constant_mcp(in_string));

        let active = "[ mcp_servers.constant ] # wired\ncommand = \"constant\"\nargs = [\"mcp\"]\n";
        assert!(has_codex_constant_mcp(active));
    }
}
