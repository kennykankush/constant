//! Universal runtime adapter layer: built-in native codecs, ACP execution bus,
//! and external `constant-adapter-<name>` plugins behind one registry.
//!
//! Built-in runtimes (`codex`, `claude`, `opencode`, `gemini`) stay zero-config
//! and cannot be hijacked by a stray binary on `PATH`. Additional coding agents
//! plug in two ways without modifying Constant's Rust core:
//!
//! 1. **ACP agents** configured in `~/.constant/runtimes.json` (or
//!    `CONSTANT_RUNTIMES`), driven uniformly over JSON-RPC 2.0 stdio via the
//!    Agent Client Protocol.
//! 2. **External plugins** (`constant-adapter-<name>` on `~/.constant/adapters/`
//!    or `PATH`) speaking Constant's 4-verb JSON-over-stdio IR contract.

pub mod acp;
pub mod plugin;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::alembic::ir::UniversalSession;
use crate::alembic::render::{RecordItemKind, record_items};
use crate::runtime::Runtime;

/// Validated runtime identifier (`[a-z0-9][a-z0-9_-]{0,31}`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RuntimeId(String);

impl RuntimeId {
    pub fn parse(raw: &str) -> Result<Self> {
        let lower = raw.trim().to_ascii_lowercase();
        let canonical = match lower.as_str() {
            "x" => "codex",
            "c" => "claude",
            "g" => "gemini",
            "o" => "opencode",
            "agy" | "a" => "antigravity",
            other => other,
        };
        if canonical.is_empty() || canonical.len() > 32 {
            bail!("invalid runtime name `{raw}` (expected 1-32 lowercase [a-z0-9_-])");
        }
        let mut chars = canonical.chars();
        let first = chars.next().unwrap();
        if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
            bail!("invalid runtime name `{raw}` (must start with a letter or digit)");
        }
        if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_') {
            bail!("invalid runtime name `{raw}` (only [a-z0-9_-] allowed)");
        }
        Ok(Self(canonical.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for RuntimeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Capabilities an adapter advertises.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    #[serde(default)]
    pub read: bool,
    #[serde(default)]
    pub write_native: bool,
    #[serde(default)]
    pub ask_native: bool,
    #[serde(default)]
    pub ask_direct: bool,
    #[serde(default)]
    pub acp: bool,
    #[serde(default)]
    pub hooks: bool,
}

impl Capabilities {
    pub fn can_ask(self) -> bool {
        self.ask_native || self.ask_direct || self.acp
    }

    pub fn labels(self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.read {
            out.push("read");
        }
        if self.write_native {
            out.push("write");
        }
        if self.ask_native {
            out.push("ask:native");
        } else if self.acp {
            out.push("ask:acp");
        } else if self.ask_direct {
            out.push("ask:direct");
        }
        if self.hooks {
            out.push("hooks");
        }
        out
    }
}

/// Configuration for an ACP-speaking coding agent in `~/.constant/runtimes.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpConfig {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

/// A discovered external `constant-adapter-<name>` executable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginSpec {
    pub id: RuntimeId,
    pub executable: PathBuf,
}

/// How an adapter is backed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdapterKind {
    Builtin(Runtime),
    Acp(AcpConfig),
    Plugin(PluginSpec),
}

impl AdapterKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Builtin(_) => "builtin",
            Self::Acp(_) => "acp",
            Self::Plugin(_) => "plugin",
        }
    }
}

/// One resolved runtime entry in [`AdapterRegistry`].
#[derive(Clone, Debug)]
pub struct AdapterEntry {
    pub id: RuntimeId,
    pub kind: AdapterKind,
    pub capabilities: Capabilities,
    pub version: Option<String>,
    pub detail: String,
    /// Optional per-target model pin parsed from `<harness>:<model>` target specs
    /// (e.g., `claude:sonnet`, `codex:o3`, `opencode:deepseek/deepseek-chat`,
    /// `agy:gemini-3-pro`).
    pub model_override: Option<String>,
}

impl AdapterEntry {
    /// Human / report label for this target cell (`claude` or `claude:sonnet`).
    pub fn display_label(&self) -> String {
        match self.model_override.as_deref() {
            Some(m) => format!("{}:{m}", self.id),
            None => self.id.as_str().to_string(),
        }
    }
}

/// Unified outcome returned by a headless consultation against an ACP or
/// external plugin adapter.
#[derive(Clone, Debug)]
pub struct DirectAskOutcome {
    pub answer: String,
    pub model: Option<String>,
    pub session: Option<String>,
    pub resume: Option<String>,
    pub usage: Option<crate::usage::TokenUsage>,
}

/// Unified registry over built-in runtimes, configured ACP agents, and
/// external `constant-adapter-*` plugins.
pub struct AdapterRegistry {
    entries: Vec<AdapterEntry>,
}

#[derive(Deserialize)]
struct RuntimesFile {
    #[serde(default)]
    runtimes: Vec<RawRuntimeConfig>,
}

#[derive(Deserialize)]
struct RawRuntimeConfig {
    name: String,
    #[serde(default = "default_acp_kind")]
    kind: String,
    command: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
}

fn default_acp_kind() -> String {
    "acp".to_string()
}

/// Where user-configured ACP runtimes live: `$CONSTANT_RUNTIMES` if set, else
/// `~/.constant/runtimes.json`.
pub fn runtimes_config_path() -> Option<PathBuf> {
    if let Some(override_path) = std::env::var_os("CONSTANT_RUNTIMES").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(override_path));
    }
    let home = std::env::var_os("HOME")?;
    Some(PathBuf::from(home).join(".constant").join("runtimes.json"))
}

impl AdapterRegistry {
    /// Build the registry. When `probe_plugins` is `true`, queries each
    /// discovered `constant-adapter-*` binary's `manifest` (bounded timeout) so
    /// `constant runtimes` reports exact versions and capabilities.
    pub fn load(probe_plugins: bool) -> Self {
        let mut entries = builtin_entries();

        // 1. User-configured ACP agents (`~/.constant/runtimes.json`).
        if let Some(cfg_path) = runtimes_config_path()
            && let Ok(text) = fs::read_to_string(&cfg_path)
            && let Ok(parsed) = serde_json::from_str::<RuntimesFile>(&text)
        {
            for raw in parsed.runtimes {
                if !raw.kind.eq_ignore_ascii_case("acp") || raw.command.trim().is_empty() {
                    continue;
                }
                let Ok(id) = RuntimeId::parse(&raw.name) else {
                    continue;
                };
                if entries.iter().any(|e| e.id == id) {
                    continue;
                }
                let detail = if raw.args.is_empty() {
                    raw.command.clone()
                } else {
                    format!("{} {}", raw.command, raw.args.join(" "))
                };
                entries.push(AdapterEntry {
                    id,
                    kind: AdapterKind::Acp(AcpConfig {
                        name: raw.name,
                        command: raw.command,
                        args: raw.args,
                        env: raw.env,
                    }),
                    capabilities: Capabilities {
                        read: false,
                        write_native: false,
                        ask_native: false,
                        ask_direct: true,
                        acp: true,
                        hooks: false,
                    },
                    version: None,
                    detail,
                    model_override: None,
                });
            }
        }

        // 2. Discovered external `constant-adapter-<name>` plugins on
        //    `~/.constant/adapters/` and `$PATH`. Built-ins and configured ACP
        //    entries always win on name collision.
        for spec in plugin::discover_plugins() {
            if entries.iter().any(|e| e.id == spec.id) {
                continue;
            }
            let detail = spec.executable.display().to_string();
            let (capabilities, version) = if probe_plugins {
                match plugin::manifest(&spec, Duration::from_secs(5)) {
                    Ok(m) => (m.capabilities, m.version),
                    Err(_) => (
                        Capabilities {
                            ask_direct: true,
                            ..Capabilities::default()
                        },
                        None,
                    ),
                }
            } else {
                (
                    Capabilities {
                        read: true,
                        write_native: true,
                        ask_direct: true,
                        ..Capabilities::default()
                    },
                    None,
                )
            };
            entries.push(AdapterEntry {
                id: spec.id.clone(),
                kind: AdapterKind::Plugin(spec),
                capabilities,
                version,
                detail,
                model_override: None,
            });
        }

        Self { entries }
    }

    pub fn all(&self) -> &[AdapterEntry] {
        &self.entries
    }

    /// Look up a runtime by name or short alias. For an external plugin whose
    /// manifest was not yet probed, queries `manifest` on demand so capability
    /// checks are exact without slowing down unrelated commands.
    pub fn resolve(&self, raw: &str) -> Result<AdapterEntry> {
        let id = RuntimeId::parse(raw)?;
        let mut entry = self
            .entries
            .iter()
            .find(|e| e.id == id)
            .cloned()
            .with_context(|| {
                let names: Vec<&str> = self.entries.iter().map(|e| e.id.as_str()).collect();
                format!(
                    "unknown runtime `{raw}` (available: {}; see `constant runtimes`)",
                    names.join(", ")
                )
            })?;
        if let AdapterKind::Plugin(ref spec) = entry.kind
            && entry.version.is_none()
            && let Ok(m) = plugin::manifest(spec, Duration::from_secs(5))
        {
            entry.capabilities = m.capabilities;
            entry.version = m.version;
        }
        Ok(entry)
    }

    /// Resolve a target specification that may optionally include a model pin:
    /// `<harness>` (e.g. `claude`, `agy`) or `<harness>:<model>` (e.g.
    /// `claude:sonnet`, `codex:o3`, `opencode:deepseek/deepseek-chat`).
    pub fn resolve_target_spec(&self, raw: &str) -> Result<AdapterEntry> {
        let trimmed = raw.trim();
        if let Some((rt_part, model_part)) = trimmed.split_once(':') {
            let model = model_part.trim();
            if model.is_empty() || model.chars().any(char::is_whitespace) {
                bail!(
                    "invalid model pin in target `{raw}` (expected `<harness>:<model>` with no whitespace)"
                );
            }
            let mut entry = self.resolve(rt_part)?;
            entry.model_override = Some(model.to_string());
            return Ok(entry);
        }
        self.resolve(trimmed)
    }
}

fn builtin_entries() -> Vec<AdapterEntry> {
    vec![
        AdapterEntry {
            id: RuntimeId("codex".to_string()),
            kind: AdapterKind::Builtin(Runtime::Codex),
            capabilities: Capabilities {
                read: true,
                write_native: true,
                ask_native: true,
                ask_direct: false,
                acp: false,
                hooks: true,
            },
            version: None,
            detail: "native rollout JSONL + state_5.sqlite".to_string(),
            model_override: None,
        },
        AdapterEntry {
            id: RuntimeId("claude".to_string()),
            kind: AdapterKind::Builtin(Runtime::Claude),
            capabilities: Capabilities {
                read: true,
                write_native: true,
                ask_native: true,
                ask_direct: false,
                acp: false,
                hooks: true,
            },
            version: None,
            detail: "native projects JSONL + history.jsonl".to_string(),
            model_override: None,
        },
        AdapterEntry {
            id: RuntimeId("opencode".to_string()),
            kind: AdapterKind::Builtin(Runtime::OpenCode),
            capabilities: Capabilities {
                read: true,
                write_native: true,
                ask_native: true,
                ask_direct: false,
                acp: true,
                hooks: true,
            },
            version: None,
            detail: "native `opencode session import/export` + `opencode run`".to_string(),
            model_override: None,
        },
        AdapterEntry {
            id: RuntimeId("antigravity".to_string()),
            kind: AdapterKind::Builtin(Runtime::Antigravity),
            capabilities: Capabilities {
                read: true,
                write_native: false,
                ask_native: true,
                ask_direct: true,
                acp: true,
                hooks: true,
            },
            version: None,
            detail: "native `transcript_full.jsonl` + `agy --input-format stream-json` (`agy acp`)"
                .to_string(),
            model_override: None,
        },
        AdapterEntry {
            id: RuntimeId("gemini".to_string()),
            kind: AdapterKind::Builtin(Runtime::Gemini),
            capabilities: Capabilities {
                read: true,
                write_native: false,
                ask_native: false,
                ask_direct: false,
                acp: false,
                hooks: false,
            },
            version: None,
            detail: "read-only carry source (never writes ~/.gemini)".to_string(),
            model_override: None,
        },
    ]
}

/// Safe prompt byte budget for Antigravity (`agy`) direct stream-json input —
/// well below `agy`'s ~189 KB single-message ceiling so the trailing
/// `=== QUESTION ===` / handover instruction is NEVER silently truncated (F-016b).
pub const AGY_PROMPT_MAX_BYTES: usize = 140_000;

/// Deterministically compile a sealed Dry Master into an unedited verbatim
/// replay prompt for ACP agents or direct-replay adapters that do not import
/// native session files.
///
/// Zero summarization and zero model calls: every conversational turn (and,
/// when `with_tools` is true, every redacted tool call and output) crosses
/// verbatim, followed by the exact question to answer.
pub fn compile_dry_replay_prompt(
    session: &UniversalSession,
    question: &str,
    with_tools: bool,
    handle: Option<&str>,
    cwd: Option<&Path>,
) -> String {
    compile_dry_replay_prompt_budgeted(session, question, with_tools, handle, cwd, None)
}

/// Same as [`compile_dry_replay_prompt`] with an optional hard UTF-8 byte cap
/// (`max_bytes`) that preserves the header, Turn 1 / pinned context, verbatim
/// tail, and trailing `=== QUESTION ===` block intact while trimming oversized
/// middle tool payloads first (F-016b).
pub fn compile_dry_replay_prompt_budgeted(
    session: &UniversalSession,
    question: &str,
    with_tools: bool,
    handle: Option<&str>,
    cwd: Option<&Path>,
    max_bytes: Option<usize>,
) -> String {
    let mut header = String::new();
    header.push_str("[Constant Dry Master — Unedited Conversation Replay]\n");
    if let Some(h) = handle {
        header.push_str(&format!("Conversation handle: {h}\n"));
    }
    if let Some(dir) = cwd {
        header.push_str(&format!("Workspace: {}\n", dir.display()));
    }
    if let Some(meta) = crate::alembic::dry_record_meta(session) {
        let sc = &meta.subconscious;
        header.push_str(&format!("Source runtime: {}", sc.runtime));
        if let Some(m) = sc.model.as_deref() {
            header.push_str(&format!(" ({m})"));
        }
        header.push('\n');
        if let Some(branch) = sc.git_branch.as_deref() {
            header.push_str(&format!("Git branch: {branch}"));
            if let Some(commit) = sc.git_commit.as_deref() {
                header.push_str(&format!(" @ {commit}"));
            }
            header.push('\n');
        }
    }
    header.push_str(
        "The transcript below is the unedited, redacted conversation history from another agent runtime. \
         Read it carefully and answer the final question using your own judgment.\n\n",
    );

    let footer = format!("=== QUESTION ===\n{}\n", question.trim());

    let clip_chars = |s: &str, limit: usize, tag: &str| -> String {
        if s.chars().count() <= limit {
            s.to_string()
        } else {
            let head: String = s.chars().take(limit).collect();
            format!("{head}\n… [{tag}: clipped to fit target prompt budget; recall full item via `constant recall`]")
        }
    };

    let items = record_items(session, with_tools);
    let render_blocks = |tool_arg_cap: Option<usize>, tool_res_cap: Option<usize>| -> Vec<String> {
        items
            .iter()
            .map(|item| match item.kind {
                RecordItemKind::Turn => {
                    let body = if let Some(cap) = tool_res_cap {
                        clip_chars(&item.text, cap.max(6_000), "turn")
                    } else {
                        item.text.clone()
                    };
                    format!("--- [turn {} | {}] ---\n{}\n\n", item.turn, item.label, body)
                }
                RecordItemKind::ToolCall => {
                    let body = if let Some(cap) = tool_arg_cap {
                        clip_chars(&item.text, cap, "tool_call")
                    } else {
                        item.text.clone()
                    };
                    format!(
                        "--- [turn {}+t{} | tool_call: {}] ---\n{}\n\n",
                        item.turn, item.tool_seq, item.label, body
                    )
                }
                RecordItemKind::ToolResult { is_error } => {
                    let tag = if is_error { "tool_error" } else { "tool_result" };
                    let body = if let Some(cap) = tool_res_cap {
                        // Preserve more detail for live tool errors than passing tool results.
                        let eff = if is_error { cap.max(2_000) } else { cap };
                        clip_chars(&item.text, eff, tag)
                    } else {
                        item.text.clone()
                    };
                    format!(
                        "--- [turn {}+t{} | {}: {}] ---\n{}\n\n",
                        item.turn, item.tool_seq, tag, item.label, body
                    )
                }
            })
            .collect()
    };

    let Some(budget) = max_bytes else {
        let mut out = header;
        for b in render_blocks(None, None) {
            out.push_str(&b);
        }
        out.push_str(&footer);
        return out;
    };

    let body_budget = budget.saturating_sub(header.len() + footer.len() + 256);

    // Pass 1: full verbatim if it already fits.
    let mut blocks = render_blocks(None, None);
    let total_bytes: usize = blocks.iter().map(String::len).sum();
    if total_bytes <= body_budget {
        let mut out = header;
        for b in blocks {
            out.push_str(&b);
        }
        out.push_str(&footer);
        return out;
    }

    // Pass 2: cap oversized tool call arguments & bulky passing outputs first
    // (fixes 26 KB `write_file` payloads blowing past `agy`'s ~189 KB cap).
    blocks = render_blocks(Some(1_200), Some(1_600));
    if blocks.iter().map(String::len).sum::<usize>() <= body_budget {
        let mut out = header;
        for b in blocks {
            out.push_str(&b);
        }
        out.push_str(&footer);
        return out;
    }

    // Pass 3: keep head (first 1-2 items: Turn 1 goal / pinned constraints) +
    // verbatim tail working backward until strictly inside `body_budget`.
    let head_count = blocks.len().min(2);
    let mut head_bytes = 0usize;
    let mut kept_head: Vec<String> = Vec::new();
    for b in blocks.iter().take(head_count) {
        if head_bytes + b.len() <= body_budget / 3 {
            head_bytes += b.len();
            kept_head.push(b.clone());
        } else {
            break;
        }
    }
    let omit_marker = format!(
        "--- [constant: middle turns omitted to fit {} KB target prompt budget — use `constant recall {}` for verbatim middle turns] ---\n\n",
        budget / 1000,
        handle.unwrap_or("<handle>")
    );
    let tail_budget = body_budget.saturating_sub(head_bytes + omit_marker.len());
    let mut kept_tail: Vec<String> = Vec::new();
    let mut tail_bytes = 0usize;
    for b in blocks.iter().skip(kept_head.len()).rev() {
        if tail_bytes + b.len() <= tail_budget {
            tail_bytes += b.len();
            kept_tail.push(b.clone());
        } else {
            break;
        }
    }
    kept_tail.reverse();

    let mut out = header;
    for b in &kept_head {
        out.push_str(b);
    }
    if kept_tail.len() < blocks.len().saturating_sub(kept_head.len()) {
        out.push_str(&omit_marker);
    }
    for b in kept_tail {
        out.push_str(&b);
    }
    out.push_str(&footer);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_id_accepts_aliases_and_rejects_hostile_names() {
        assert_eq!(RuntimeId::parse("c").unwrap().as_str(), "claude");
        assert_eq!(RuntimeId::parse("X").unwrap().as_str(), "codex");
        assert_eq!(RuntimeId::parse("o").unwrap().as_str(), "opencode");
        assert_eq!(RuntimeId::parse("my-custom_agent1").unwrap().as_str(), "my-custom_agent1");

        assert!(RuntimeId::parse("").is_err());
        assert!(RuntimeId::parse("../escape").is_err());
        assert!(RuntimeId::parse("-bad").is_err());
        assert!(RuntimeId::parse("has space").is_err());
        assert!(RuntimeId::parse("semi;colon").is_err());
    }

    #[test]
    fn dry_replay_prompt_preserves_turns_and_tools_verbatim() {
        use crate::alembic::ir::{
            ContentBlock, MessageEvent, SessionEvent, ToolCallEvent, ToolResultEvent,
        };

        let mut s = UniversalSession::new("replay-1".into());
        s.events.push(SessionEvent::Message(MessageEvent {
            id: None,
            parent_id: None,
            role: "user".into(),
            timestamp: None,
            blocks: vec![ContentBlock::text("text", "Do not use YAML.")],
            metadata: Default::default(),
        }));
        s.events.push(SessionEvent::ToolCall(ToolCallEvent {
            id: None,
            parent_id: None,
            call_id: "c1".into(),
            name: "Bash".into(),
            timestamp: None,
            arguments: serde_json::json!({"cmd": "cargo test"}),
            metadata: Default::default(),
        }));
        s.events.push(SessionEvent::ToolResult(ToolResultEvent {
            id: None,
            parent_id: None,
            call_id: "c1".into(),
            timestamp: None,
            output: serde_json::Value::String("ECONNRESET".into()),
            is_error: true,
            metadata: Default::default(),
        }));

        let without_tools = compile_dry_replay_prompt(&s, "What broke?", false, Some("cobalt-37"), None);
        assert!(without_tools.contains("Do not use YAML."));
        assert!(!without_tools.contains("ECONNRESET"));
        assert!(without_tools.contains("What broke?"));

        let with_tools = compile_dry_replay_prompt(&s, "What broke?", true, Some("cobalt-37"), None);
        assert!(with_tools.contains("tool_call: Bash"));
        assert!(with_tools.contains("tool_error: Bash"));
        assert!(with_tools.contains("ECONNRESET"));
    }
}
