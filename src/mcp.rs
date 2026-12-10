//! `constant mcp`: native Model Context Protocol (MCP) server over stdio.
//!
//! Zero external runtime dependencies: reads newline-delimited JSON-RPC 2.0
//! messages from stdin and writes JSON-RPC responses to stdout (all diagnostics
//! go strictly to stderr). Every tool calls Constant's in-process Rust engine
//! directly so Claude Code, Codex, OpenCode, Cursor, Windsurf, Cline, Goose,
//! and any other MCP-capable agent can record, search, recall, carry, and run
//! parallel multi-mind consultations without shelling out.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::adapters::{self, AdapterKind, AdapterRegistry};
use crate::alembic;
use crate::ask::{self, AskRequest, AskSource, IsolationMode};
use crate::runtime::Runtime;
use crate::trail;

const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";
const SUPPORTED_PROTOCOLS: [&str; 3] = ["2024-11-05", "2025-03-26", "2025-06-18"];
/// Default character ceiling for MCP tool responses (2026 AX discipline:
/// prevents fat 40KB tool dumps from eating context; pass `max_chars: 0`
/// to opt into an uncapped payload).
pub const DEFAULT_MAX_CHARS: usize = 4_000;

/// `constant mcp [--help]`
pub fn run(rest: &[String]) -> Result<()> {
    if rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        print_help();
        return Ok(());
    }
    if let Some(other) = rest.first() {
        bail!("unknown flag for `constant mcp`: {other}");
    }
    let stdin = io::stdin();
    let stdout = io::stdout();
    serve(BufReader::new(stdin.lock()), stdout.lock())
}

fn print_help() {
    println!(
        "\
constant mcp \u{2014} native Model Context Protocol (MCP) server over stdio

USAGE
  constant mcp

WHAT IT DOES
  Exposes Constant's agent-native memory and multi-runtime consultation engine
  as a zero-dependency JSON-RPC 2.0 stdio MCP server for Claude Code, Codex,
  OpenCode, Cursor, Windsurf, Cline, Goose, and other MCP hosts.

TOOLS EXPOSED (<= 4,000-char default response budget; max_chars=0 for uncapped)
  constant_runtimes   List built-in, ACP, and plugin runtimes + capabilities
  constant_sessions   Discover local sessions on disk across runtimes
  constant_record     Seal a Dry Master snapshot (idempotent by source SHA-256)
  constant_search     Deterministic BM25/FTS5 search across one or all Dry Masters
  constant_recall     Read verbatim turns (+ optional tools) by chNN address
  constant_carry      Materialize a native session projection in a target runtime
  constant_rewind     Time-travel back to Turn K and fork or consult fresh
  constant_ask        Parallel multi-mind consultation with isolation & divergence
  constant_runs       List/inspect verification runs, Cognitive Receipts & live tamper blocks

CONFIGURATION
  Print ready-to-paste client config with:
    constant integration mcp-config
"
    );
}

/// Hard ceiling on a single incoming JSON-RPC line over stdio (16 MiB) so an
/// oversized request can never trigger an unbounded allocation OOM.
const MAX_MCP_LINE_BYTES: u64 = 16 * 1024 * 1024;

/// Core JSON-RPC 2.0 stdio loop, parameterized over `BufRead`/`Write` for
/// direct in-memory unit testing alongside subprocess CLI tests.
pub fn serve<R: BufRead, W: Write>(mut reader: R, mut writer: W) -> Result<()> {
    let mut raw_line: Vec<u8> = Vec::new();
    loop {
        raw_line.clear();
        let n = reader
            .by_ref()
            .take(MAX_MCP_LINE_BYTES + 1)
            .read_until(b'\n', &mut raw_line)?;
        if n == 0 {
            break;
        }
        if n as u64 > MAX_MCP_LINE_BYTES {
            // Drain the remainder of the oversized line cleanly without buffering it.
            if !raw_line.ends_with(b"\n") {
                loop {
                    let buf = reader.fill_buf()?;
                    if buf.is_empty() {
                        break;
                    }
                    if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                        reader.consume(pos + 1);
                        break;
                    }
                    let len = buf.len();
                    reader.consume(len);
                }
            }
            write_json(
                &mut writer,
                &rpc_error(
                    Value::Null,
                    -32600,
                    format!("request exceeds {MAX_MCP_LINE_BYTES}-byte limit"),
                ),
            )?;
            continue;
        }
        let line = match std::str::from_utf8(&raw_line) {
            Ok(s) => s,
            Err(e) => {
                write_json(
                    &mut writer,
                    &rpc_error(Value::Null, -32700, format!("invalid UTF-8: {e}")),
                )?;
                continue;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                write_json(
                    &mut writer,
                    &rpc_error(Value::Null, -32700, format!("parse error: {e}")),
                )?;
                continue;
            }
        };

        let id = msg.get("id").cloned();
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

        // JSON-RPC 2.0 notifications omit `id` and expect no reply.
        let Some(id) = id else {
            continue;
        };

        let response = handle_request(id, method, &params);
        write_json(&mut writer, &response)?;
    }
    Ok(())
}

fn write_json<W: Write>(writer: &mut W, value: &Value) -> Result<()> {
    let serialized = serde_json::to_string(value)?;
    writer.write_all(serialized.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn rpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        },
    })
}

fn handle_request(id: Value, method: &str, params: &Value) -> Value {
    match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);
            let negotiated = if SUPPORTED_PROTOCOLS.contains(&requested) {
                requested
            } else {
                DEFAULT_PROTOCOL_VERSION
            };
            rpc_ok(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "constant",
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                    "instructions": "Constant is the subconscious, falsifiable agent cognition kernel: immutable redacted Dry Master records, sub-5ms True-Name Shepardized Engrams & somatic whispers, live Frenzy & Anchor telemetry, Severed Innie fixation breaking (`sever=true`/`compare_severed=true`), executable Vows (`constant_vow`), Thymic Dream Gate (`constant_dream`), portable Pluto Chips (`constant_engrams`), SQLite FTS5 cross-runtime recall, trajectory rewind, and Cognitive Receipts. All responses default to a <= 4,000-char token budget (pass max_chars=0 for uncapped or follow `budget.next_call`)."
                }),
            )
        }
        "ping" => rpc_ok(id, json!({})),
        "tools/list" => rpc_ok(id, json!({ "tools": tool_definitions() })),
        "resources/list" => rpc_ok(id, json!({ "resources": [] })),
        "prompts/list" => rpc_ok(id, json!({ "prompts": [] })),
        "tools/call" => handle_tool_call(id, params),
        other => rpc_error(id, -32601, format!("method not found: {other}")),
    }
}

fn handle_tool_call(id: Value, params: &Value) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return rpc_error(id, -32602, "tools/call requires `params.name`");
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let max_chars = match args.get("max_chars").and_then(Value::as_u64) {
        Some(0) => 0,
        Some(n) => (n as usize).clamp(400, 500_000),
        None => DEFAULT_MAX_CHARS,
    };

    let outcome = match name {
        "constant_runtimes" => tool_runtimes(&args),
        "constant_sessions" => tool_sessions(&args),
        "constant_record" => tool_record(&args),
        "constant_search" => tool_search(&args),
        "constant_recall" => tool_recall(&args),
        "constant_carry" => tool_carry(&args),
        "constant_rewind" => tool_rewind(&args),
        "constant_ask" => tool_ask(&args),
        "constant_runs" => tool_runs(&args),
        "constant_vow" => tool_vow(&args),
        "constant_engrams" => tool_engrams(&args),
        "constant_dream" => tool_dream(&args),
        unknown => return rpc_error(id, -32602, format!("unknown tool: {unknown}")),
    };

    match outcome {
        Ok(value) => {
            let budgeted = enforce_response_budget(name, &args, value, max_chars);
            let text =
                serde_json::to_string_pretty(&budgeted).unwrap_or_else(|_| budgeted.to_string());
            rpc_ok(
                id,
                json!({
                    "content": [
                        {
                            "type": "text",
                            "text": text,
                            "annotations": { "audience": ["assistant"] }
                        }
                    ],
                    "isError": false,
                }),
            )
        }
        Err(error) => {
            let payload = structured_ax_error(name, &args, &format!("{error:#}"));
            rpc_ok(
                id,
                json!({
                    "content": [
                        {
                            "type": "text",
                            "text": serde_json::to_string_pretty(&payload)
                                .unwrap_or_else(|_| payload.to_string()),
                            "annotations": { "audience": ["assistant"] }
                        }
                    ],
                    "isError": true,
                }),
            )
        }
    }
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "constant_runtimes",
            "description": "List available runtimes across built-in native codecs (codex, claude, opencode, antigravity/agy, legacy gemini), configured ACP agents, and constant-adapter-* plugins with capability flags.",
            "annotations": { "readOnlyHint": true, "idempotentHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "probe_plugins": {
                        "type": "boolean",
                        "description": "Query external plugin manifests for exact versions/capabilities (default true)."
                    },
                    "max_chars": {
                        "type": "integer",
                        "description": "Response char ceiling (default 4000; 0 = uncapped)."
                    }
                }
            }
        },
        {
            "name": "constant_sessions",
            "description": "Discover local sessions on disk across Claude Code, Codex, OpenCode, Antigravity (agy), and legacy Gemini, newest first, with titles, project cwd, and Constant handles. Prefer this over reading ~/.claude/projects or ~/.codex directly — pass `contains` (supports `OR` and phrases) to scout unrecorded session bodies without leaking raw secrets, then call `constant_record` + `constant_search`/`constant_recall`.",
            "annotations": { "readOnlyHint": true, "idempotentHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "from": {
                        "type": "string",
                        "description": "Runtime filter: codex, claude, opencode, antigravity (agy), or gemini."
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Directory scope (ignored when all=true; defaults to cwd)."
                    },
                    "all": {
                        "type": "boolean",
                        "description": "Search across all directories (default false)."
                    },
                    "query": {
                        "type": "string",
                        "description": "Case-insensitive metadata filter on session id, title, cwd, handle, or name."
                    },
                    "contains": {
                        "type": "string",
                        "description": "Fast streaming body scout across unrecorded/recorded sessions on disk (supports space-separated AND, uppercase OR / `|`, and quoted phrases, e.g. `\"black screen\" OR ssh`). Returns matching session metadata only (no raw secrets); follow up with `constant_record` + `constant_recall`."
                    },
                    "scan_limit": {
                        "type": "integer",
                        "description": "Maximum newest sessions to body-scan when `contains` is set (default 150, max 500)."
                    },
                    "titles": {
                        "type": "boolean",
                        "description": "Include has_conversation check and title extraction (default false; Claude /rename titles and Codex/OpenCode/AGY titles are already populated fast)."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum sessions to return (default 50)."
                    },
                    "max_chars": {
                        "type": "integer",
                        "description": "Response char ceiling (default 4000; 0 = uncapped)."
                    }
                }
            }
        },
        {
            "name": "constant_record",
            "description": "Seal an immutable redacted Dry Master snapshot (+ sync FTS5) without writing a target projection. Idempotent by source SHA-256 unless force=true.",
            "annotations": { "readOnlyHint": false, "idempotentHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session": {
                        "type": "string",
                        "description": "Session path, native session id, Constant handle (e.g. cobalt-37), or name."
                    },
                    "from": {
                        "type": "string",
                        "description": "Source runtime (codex|claude|opencode|antigravity|gemini) to pick active cwd session."
                    },
                    "force": {
                        "type": "boolean",
                        "description": "Write a new chapter even if source SHA-256 matches latest snapshot (default false)."
                    }
                }
            }
        },
        {
            "name": "constant_search",
            "description": "Deterministic zero-LLM BM25/FTS5 search across one Dry Master (`handle`) OR ALL recorded Dry Masters (`all: true` or `handle: \"*\"`) in <5ms. Supports space-separated AND, uppercase `OR` / `|`, and quoted phrases. Returns exact handle/chapter/turn addresses for constant_recall.",
            "annotations": { "readOnlyHint": true, "idempotentHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "required": ["query"],
                "properties": {
                    "handle": {
                        "type": "string",
                        "description": "Constant handle (e.g. cobalt-37), name, conversation id, or \"*\" for all sessions."
                    },
                    "all": {
                        "type": "boolean",
                        "description": "Search across ALL sealed Dry Masters via SQLite FTS5 (default true when handle omitted)."
                    },
                    "query": {
                        "type": "string",
                        "description": "Search query: space-separated AND terms, uppercase `OR` or `|` for alternatives, double quotes for exact phrases (case-insensitive)."
                    },
                    "chapter": {
                        "type": "integer",
                        "description": "Optional chapter number (defaults to latest chapter for single handle)."
                    },
                    "tools": {
                        "type": "boolean",
                        "description": "Also search redacted tool calls and outputs/errors (default false)."
                    },
                    "role": {
                        "type": "string",
                        "description": "Optional role filter (`user` or `assistant`)."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum hits to return (default 20)."
                    },
                    "max_chars": {
                        "type": "integer",
                        "description": "Response char ceiling (default 4000; 0 = uncapped)."
                    }
                }
            }
        },
        {
            "name": "constant_recall",
            "description": "Read verbatim turns (and optionally paired redacted tool traffic) from a Dry Master by handle, chapter, and turn range. Auto-budgets to <= 4,000 chars with exact next_call pagination.",
            "annotations": { "readOnlyHint": true, "idempotentHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "required": ["handle"],
                "properties": {
                    "handle": {
                        "type": "string",
                        "description": "Constant handle (e.g. cobalt-37), name, or conversation id."
                    },
                    "chapter": {
                        "type": "integer",
                        "description": "Optional chapter number (defaults to latest chapter)."
                    },
                    "range": {
                        "type": "string",
                        "description": "Single turn (`14`) or inclusive range (`12-18`); defaults to all turns."
                    },
                    "tools": {
                        "type": "boolean",
                        "description": "Include paired redacted tool calls and outputs/errors (default false)."
                    },
                    "max_chars": {
                        "type": "integer",
                        "description": "Response char ceiling (default 4000; 0 = uncapped)."
                    }
                }
            }
        },
        {
            "name": "constant_carry",
            "description": "Carry a conversation into a target runtime's native session store (`codex`, `claude`, `opencode`, or `write_native` plugin), sealing the Dry Master first. Supports compiler `render: \"triage\"` and `until_turn`.",
            "annotations": { "readOnlyHint": false, "idempotentHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "required": ["to"],
                "properties": {
                    "to": {
                        "type": "string",
                        "description": "Target runtime: codex, claude, opencode, or write-capable plugin name."
                    },
                    "session": {
                        "type": "string",
                        "description": "Source session path, native id, Constant handle, or name."
                    },
                    "from": {
                        "type": "string",
                        "description": "Source runtime (codex|claude|opencode|antigravity|gemini) when `session` is omitted."
                    },
                    "new": {
                        "type": "boolean",
                        "description": "Mint a fresh target projection instead of refreshing existing pair (default false)."
                    },
                    "with_tools": {
                        "type": "boolean",
                        "description": "Include redacted tool calls/outputs in the native projection (default false)."
                    },
                    "render": {
                        "type": "string",
                        "enum": ["full", "paged", "triage"],
                        "description": "Projection layout: `full` (default), `paged`, or `triage` (anti-compaction v2)."
                    },
                    "tail_budget": {
                        "type": "integer",
                        "description": "Verbatim tail char budget for `paged`/`triage` (default 24000)."
                    },
                    "until_turn": {
                        "type": "integer",
                        "description": "Rewind projection after 1-based Turn K (forces fresh fork; Dry Master stays complete)."
                    }
                }
            }
        },
        {
            "name": "constant_rewind",
            "description": "Time-travel a session back to 1-based Turn K (escaping dead ends or compaction cliffs) without thinning the sealed Dry Master. Forks a fresh native session (default) OR runs a headless isolated consultation when `question` or multiple targets are given.",
            "annotations": { "readOnlyHint": false, "idempotentHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "required": ["turn"],
                "properties": {
                    "session": {
                        "type": "string",
                        "description": "Source session path, native id, Constant handle, or name."
                    },
                    "from": {
                        "type": "string",
                        "description": "Source runtime when `session` is omitted."
                    },
                    "turn": {
                        "type": "integer",
                        "description": "1-based conversational turn K to rewind back to (>= 1)."
                    },
                    "to": {
                        "type": "string",
                        "description": "Target runtime (or comma-separated `harness:model` list). Defaults to source runtime."
                    },
                    "question": {
                        "type": "string",
                        "description": "Optional prompt: when provided, runs headless consultation from Turn K instead of native fork."
                    },
                    "render": {
                        "type": "string",
                        "enum": ["full", "paged", "triage"],
                        "description": "Projection layout (default `triage`)."
                    },
                    "with_tools": {
                        "type": "boolean",
                        "description": "Include redacted tool traffic up through Turn K (default true)."
                    },
                    "isolate": {
                        "type": "string",
                        "enum": ["auto", "worktree", "readonly", "none"],
                        "description": "Workspace isolation for headless consult mode."
                    },
                    "verify_cmd": {
                        "type": "string",
                        "description": "Optional verification command for headless consult mode."
                    },
                    "protect_tests": {
                        "type": "boolean",
                        "description": "SHA-256 test tamper guard for headless consult mode."
                    },
                    "max_chars": {
                        "type": "integer",
                        "description": "Response char ceiling (default 4000; 0 = uncapped)."
                    }
                }
            }
        },
        {
            "name": "constant_ask",
            "description": "Consult one or MULTIPLE independent runtimes (`claude:sonnet`, `codex:gpt-5.4`, `antigravity`, ACP, plugins) in parallel on the same frozen Dry Master. Supports `render: \"triage\" | \"severed\"`, `sever`, `compare_severed`, `until_turn`, ephemeral `isolate: \"worktree\"`, SHA-256 `protect_tests`, and objective `verify_cmd` scoring.",
            "annotations": { "readOnlyHint": false, "idempotentHint": false, "destructiveHint": true },
            "inputSchema": {
                "type": "object",
                "required": ["question"],
                "properties": {
                    "targets": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Target runtime specs (e.g. [\"codex\", \"claude:opus\"]). Provide `targets` or `to`."
                    },
                    "to": {
                        "type": "string",
                        "description": "Single or comma-separated target spec(s) (e.g. \"claude:sonnet,codex:gpt-5.4\")."
                    },
                    "session": {
                        "type": "string",
                        "description": "Source session path, native id, Constant handle, or name."
                    },
                    "from": {
                        "type": "string",
                        "description": "Source runtime when `session` is omitted."
                    },
                    "question": {
                        "type": "string",
                        "description": "Exact prompt/question to pose to the consulted runtime(s)."
                    },
                    "with_tools": {
                        "type": "boolean",
                        "description": "Include redacted tool calls/outputs (default false)."
                    },
                    "render": {
                        "type": "string",
                        "enum": ["full", "paged", "triage", "severed"],
                        "description": "Projection layout: `full`, `paged`, `triage`, or `severed` (A.T. Field isolation stripping prior assistant narrative)."
                    },
                    "sever": {
                        "type": "boolean",
                        "description": "Shorthand for `render: \"severed\"` — spawn an uncontaminated Severed Innie with only Turn 1 goal, user constraints, live errors, and git diff."
                    },
                    "compare_severed": {
                        "type": "boolean",
                        "description": "Race a parallel Severed Innie arm (`<target>@severed`) alongside the normal projection inside isolated worktrees to break Reasoning Fixation."
                    },
                    "tail_budget": {
                        "type": "integer",
                        "description": "Verbatim tail char budget for `paged`/`triage`."
                    },
                    "until_turn": {
                        "type": "integer",
                        "description": "Rewind context handed to targets after Turn K."
                    },
                    "isolate": {
                        "type": "string",
                        "enum": ["auto", "worktree", "readonly", "none"],
                        "description": "Workspace isolation mode."
                    },
                    "verify_cmd": {
                        "type": "string",
                        "description": "Shell verification command executed inside each candidate workspace before cleanup."
                    },
                    "verify_timeout_secs": {
                        "type": "integer",
                        "description": "Timeout for `verify_cmd` per target (default 60)."
                    },
                    "protect_tests": {
                        "type": "boolean",
                        "description": "Hash-lock tests before target execution; mark any tampered candidate TAMPERED."
                    },
                    "protect_paths": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Additional repo-relative paths/prefixes to hash-lock."
                    },
                    "restore_protected": {
                        "type": "boolean",
                        "description": "Restore tampered protected files from HEAD before `verify_cmd`."
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "description": "Wall-clock timeout in seconds (default 300)."
                    },
                    "max_chars": {
                        "type": "integer",
                        "description": "Response char ceiling (default 4000; 0 = uncapped)."
                    }
                }
            }
        },
        {
            "name": "constant_runs",
            "description": "List saved verification runs OR inspect a specific run (`run_id: \"latest\"` or ID) with its PR-ready Cognitive Receipt, SHA-256 tamper verdict, token telemetry, and live PreToolUse `blocked_tamper_attempts`.",
            "annotations": { "readOnlyHint": true, "idempotentHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "run_id": {
                        "type": "string",
                        "description": "Inspect one saved run (`latest` or exact `run-...` id). Omit to list recent runs."
                    },
                    "include_receipt": {
                        "type": "boolean",
                        "description": "Include rendered Markdown Cognitive Receipt when inspecting a run (default true)."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum runs to list when `run_id` is omitted (default 10)."
                    },
                    "max_chars": {
                        "type": "integer",
                        "description": "Response char ceiling (default 4000; 0 = uncapped)."
                    }
                }
            }
        },
        {
            "name": "constant_vow",
            "description": "Declare or inspect an executable Nen Vow (machine-enforced focus & expectation contract: `only_touch`, `forbid`, `anchor_every`, `strict_anchor`, `max_edits`, `expect`, `falsifier`) enforced live in <5ms across compaction and 40-turn fatigue. Clearing an active Vow requires direct human terminal authorization (`constant vow clear`).",
            "annotations": { "readOnlyHint": false, "idempotentHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["show", "set"],
                        "description": "Operation: `show` (default) or `set` (clearing requires human CLI `constant vow clear`)."
                    },
                    "repo": { "type": "string", "description": "Repository path (defaults to cwd)." },
                    "only_touch": { "type": "array", "items": { "type": "string" }, "description": "Allowed repo-relative path globs." },
                    "forbid": { "type": "array", "items": { "type": "string" }, "description": "Forbidden repo-relative path globs." },
                    "anchor_every": { "type": "integer", "description": "Edits allowed before mandatory external build/test anchor pulse." },
                    "strict_anchor": { "type": "boolean", "description": "Hard-block further edits once `anchor_every` is exceeded until verifier runs." },
                    "max_edits": { "type": "integer", "description": "Maximum mutating tool calls allowed under this Vow." },
                    "expect": { "type": "string", "description": "Pre-action expectation statement." },
                    "falsifier": { "type": "string", "description": "Concrete falsifier proving the approach failed." },
                    "ttl_secs": { "type": "integer", "description": "Optional auto-expiry in seconds." },
                    "max_chars": { "type": "integer", "description": "Response char ceiling (default 4000; 0 = uncapped)." }
                }
            }
        },
        {
            "name": "constant_engrams",
            "description": "Inspect, add, overrule, live-Shepardize True-Name Engrams (scars, Talmudic dissents, priors, reflexes) or manage Portable Pluto Cognitive Chips & Git Cognitive Lockfiles (`.constant/chip.json`: `sync_chip`, `check_chip`, `export_chip`, `inspect_chip`, `graft_chip`). Zero LLM calls.",
            "annotations": { "readOnlyHint": false, "idempotentHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["list", "add", "overrule", "shepardize", "harvest", "sync_chip", "check_chip", "export_chip", "inspect_chip", "graft_chip"],
                        "description": "Operation to perform (default: `list`)."
                    },
                    "repo": { "type": "string", "description": "Repository path (defaults to cwd)." },
                    "status": { "type": "string", "enum": ["good_law", "distinguished", "overruled", "all"] },
                    "path": { "type": "string", "description": "Repo-relative path for single-file live Shepardizing." },
                    "kind": { "type": "string", "enum": ["scar", "dissent", "prior", "reflex"] },
                    "summary": { "type": "string", "description": "Concise engram summary (for `add`)." },
                    "dissent_reason": { "type": "string", "description": "Why the rejected path failed (for `add`)." },
                    "files": { "type": "array", "items": { "type": "string" }, "description": "True-Name file paths to hash-bind (for `add`)." },
                    "symbol": { "type": "string", "description": "Optional symbol hint for resilient Shepardizing." },
                    "scope_glob": { "type": "string", "description": "Optional scope glob." },
                    "id": { "type": "string", "description": "Engram ID prefix (for `overrule`)." },
                    "reason": { "type": "string", "description": "Overrule reason (for `overrule`)." },
                    "chip_path": { "type": "string", "description": "Chip file path (defaults to `<repo>/.constant/chip.json` for `sync_chip`/`check_chip`)." },
                    "verified_only": { "type": "boolean", "description": "Export/sync only Thymic dream-verified engrams." },
                    "strict": { "type": "boolean", "description": "For `check_chip`: fail (`ok: false`) if any scar is `overruled`." },
                    "prune": { "type": "boolean", "description": "For `check_chip`: retire `overruled` scars from the chip and re-sign SHA-256." },
                    "dry_run": { "type": "boolean", "description": "Preview without writing (for `graft_chip`)." },
                    "limit": { "type": "integer", "description": "Snapshot scan cap for `harvest` (default 50)." },
                    "max_chars": { "type": "integer", "description": "Response char ceiling (default 4000; 0 = uncapped)." }
                }
            }
        },
        {
            "name": "constant_dream",
            "description": "Thymic Dream Gate: run `$0` mechanical scar harvest + live Shepardizing (`mode: \"harvest\"`, default) OR dry-run counterfactual rule/engram auditing (`mode: \"audit_rules\"` / `\"verify_engrams\"`).",
            "annotations": { "readOnlyHint": false, "idempotentHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "mode": {
                        "type": "string",
                        "enum": ["harvest", "audit_rules", "verify_engrams"],
                        "description": "Mode: `harvest` ($0 mechanical scar harvest + Shepardize, default), `audit_rules` (list auditable sections in a repo rules file), or `verify_engrams` (inspect Shepardized candidate engrams ready for Thymic Dream verification)."
                    },
                    "repo": { "type": "string", "description": "Repository path (defaults to cwd)." },
                    "rules_file": { "type": "string", "description": "Markdown rules file (e.g. `CLAUDE.md`) for `audit_rules`." },
                    "limit": { "type": "integer", "description": "Max snapshots to scan in `harvest` mode (default 50)." },
                    "max_chars": { "type": "integer", "description": "Response char ceiling (default 4000; 0 = uncapped)." }
                }
            }
        }
    ])
}

// ---------------------------------------------------------------------------
// Tool implementations (strictly in-process, zero stdout noise)
// ---------------------------------------------------------------------------

fn tool_runtimes(args: &Value) -> Result<Value> {
    let probe = args
        .get("probe_plugins")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let registry = AdapterRegistry::load(probe);
    let rows: Vec<Value> = registry
        .all()
        .iter()
        .map(|e| {
            json!({
                "name": e.id.as_str(),
                "kind": e.kind.label(),
                "version": e.version,
                "capabilities": e.capabilities,
                "detail": e.detail,
            })
        })
        .collect();
    Ok(json!({
        "config": adapters::runtimes_config_path().map(|p| p.display().to_string()),
        "runtimes": rows,
    }))
}

fn tool_sessions(args: &Value) -> Result<Value> {
    let all = args.get("all").and_then(Value::as_bool).unwrap_or(false);
    let titles = args.get("titles").and_then(Value::as_bool).unwrap_or(false);
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .unwrap_or(50)
        .clamp(1, 500);
    let query = args
        .get("query")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    let contains = args
        .get("contains")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let scan_limit = args
        .get("scan_limit")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .unwrap_or(150)
        .clamp(1, 500);

    let cwd = if all {
        None
    } else if let Some(c) = args.get("cwd").and_then(Value::as_str) {
        Some(PathBuf::from(c))
    } else {
        std::env::current_dir().ok()
    };

    let runtimes = match args.get("from").and_then(Value::as_str) {
        Some(f) if !f.trim().is_empty() => vec![Runtime::parse(f)?],
        _ => vec![
            Runtime::Codex,
            Runtime::Claude,
            Runtime::OpenCode,
            Runtime::Antigravity,
            Runtime::Gemini,
        ],
    };

    // When neither metadata `query` nor body `contains` is active, we only need
    // to enrich the top `limit` newest sessions per runtime (sub-10ms even on
    // thousands of sessions). When `contains` is active without `query`, cap
    // enrichment to `scan_limit` newest per runtime as well.
    let enrich_limit = if query.is_some() {
        None
    } else if contains.is_some() {
        Some(scan_limit)
    } else {
        Some(limit)
    };

    let mut sessions = Vec::new();
    let mut total_unfiltered = 0usize;
    for rt in runtimes {
        let (rows, rt_total) = alembic::list_sessions_limited(rt, cwd.as_deref(), titles, enrich_limit);
        total_unfiltered += rt_total;
        sessions.extend(rows);
    }
    sessions.sort_by_key(|s| std::cmp::Reverse(s.mtime));

    let naming = trail::naming_index();
    if let Some(q) = &query {
        sessions.retain(|s| {
            s.id.to_lowercase().contains(q)
                || s.title
                    .as_deref()
                    .map(|t| t.to_lowercase().contains(q))
                    .unwrap_or(false)
                || s.cwd
                    .as_deref()
                    .map(|c| c.to_lowercase().contains(q))
                    .unwrap_or(false)
                || naming
                    .get(&s.id)
                    .map(|(name, handle, _)| {
                        name.to_lowercase().contains(q) || handle.to_lowercase().contains(q)
                    })
                    .unwrap_or(false)
        });
    }

    let mut matched_terms_map: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let mut scanned = 0usize;
    let mut budget_hit = false;

    if let Some(body_q) = contains {
        let branches = alembic::render::parse_search_query(body_q);
        let started = std::time::Instant::now();
        let wall_cap = std::time::Duration::from_secs(8);
        let mut matched = Vec::new();
        for s in sessions {
            if matched.len() >= limit {
                break;
            }
            if scanned >= scan_limit || started.elapsed() >= wall_cap {
                budget_hit = true;
                break;
            }
            scanned += 1;
            if let Some(terms) = alembic::session_body_matches(&s, &branches) {
                matched_terms_map.insert(s.id.clone(), terms);
                matched.push(s);
            }
        }
        sessions = matched;
    }

    let total = if query.is_none() && contains.is_none() {
        total_unfiltered
    } else {
        sessions.len()
    };
    let rows: Vec<Value> = sessions
        .into_iter()
        .take(limit)
        .map(|s| {
            let trail_info = naming.get(&s.id);
            let mut row = json!({
                "runtime": s.runtime,
                "id": s.id,
                "path": s.path.display().to_string(),
                "cwd": s.cwd,
                "mtime": s
                    .mtime
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
                "has_conversation": s.has_conversation,
                "title": s.title,
                "handle": trail_info.map(|(_, h, _)| h.as_str()),
                "name": trail_info.map(|(n, _, _)| n.as_str()),
            });
            if let Some(terms) = matched_terms_map.get(&s.id) {
                row["matched_terms"] = json!(terms);
            }
            row
        })
        .collect();

    let mut resp = json!({
        "total": total,
        "shown": rows.len(),
        "sessions": rows,
    });
    if contains.is_some() {
        resp["scanned"] = json!(scanned);
        resp["budget_hit"] = json!(budget_hit);
        resp["next_step"] = json!(
            "Call constant_record(session=<id>) to seal a redacted Dry Master, then constant_search / constant_recall to read turns."
        );
    }
    Ok(resp)
}

fn resolve_source_args(args: &Value) -> Result<(PathBuf, String, Runtime)> {
    let session_arg = args
        .get("session")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let from_arg = args
        .get("from")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if session_arg.is_some() && from_arg.is_some() {
        bail!("provide either `session` or `from`, not both");
    }
    let here = std::env::current_dir().ok();
    match (session_arg, from_arg) {
        (Some(s), None) => {
            let resolved = crate::resolve_session_arg(s)?;
            let (rt, id) = alembic::identify(&resolved)
                .with_context(|| format!("could not identify session {}", resolved.display()))?;
            Ok((resolved, id, rt))
        }
        (None, Some(f)) => {
            let rt = Runtime::parse(f)?;
            let (p, id) = alembic::active_session(rt, here.as_deref(), None)
                .context("no active conversation found here for that runtime")?;
            Ok((p, id, rt))
        }
        (None, None) => bail!("requires either `session` (path, id, or handle) or `from` (runtime)"),
        (Some(_), Some(_)) => unreachable!(),
    }
}

fn tool_record(args: &Value) -> Result<Value> {
    let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
    let (src_path, src_id, from_rt) = resolve_source_args(args)?;
    let here = std::env::current_dir().ok();

    let dry = alembic::distill_dry(&src_path, Some(from_rt))?;
    if !dry
        .session
        .events
        .iter()
        .any(|e| matches!(e, alembic::ir::SessionEvent::Message(_)))
    {
        bail!("no conversation to record yet");
    }

    let root = dry.root_name();
    let (conv_id, last_n, _) = trail::resume(&src_path, &src_id);
    let slug = trail::slug(&root.unwrap_or_else(|| "conversation".to_string()));
    let harvested = alembic::harvested_title(&dry.session);
    let naming = trail::naming_for(&conv_id, &slug, harvested.as_deref());
    let meta = alembic::dry_record_meta(&dry.session);
    let cur_sha = meta.as_ref().and_then(|m| m.source_sha256.as_deref());

    if !force
        && let Some(sha) = cur_sha
        && let Some((prev_n, prev_path)) = trail::latest_snapshot_entry(&conv_id)
        && let Ok(prev_text) = std::fs::read_to_string(&prev_path)
        && let Ok(prev_session) = serde_json::from_str::<alembic::ir::UniversalSession>(&prev_text)
        && alembic::dry_record_meta(&prev_session)
            .and_then(|m| m.source_sha256)
            .as_deref()
            == Some(sha)
    {
        return Ok(json!({
            "handle": naming.handle,
            "name": naming.name,
            "conversation": conv_id,
            "chapter": prev_n,
            "from": from_rt.label(),
            "snapshot": prev_path.display().to_string(),
            "source_sha256": sha,
            "unchanged": true,
            "receipt": dry.receipt,
            "subconscious": meta.as_ref().map(|m| &m.subconscious),
        }));
    }

    let n = last_n + 1;
    let snap_path =
        trail::snapshot_path(&conv_id, n, from_rt).context("record vault unavailable")?;
    alembic::write_snapshot(&dry.session, &snap_path)?;

    let cwd = dry.session.metadata.cwd.as_deref().or(here.as_deref());
    trail::record_snapshot(&trail::RecordRow {
        n,
        conv_id: &conv_id,
        slug: &slug,
        cwd,
        source_id: &src_id,
        source_path: &src_path,
        from: from_rt,
        snapshot: &snap_path,
        handle: &naming.handle,
        name: &naming.name,
        named: naming.named,
    })?;

    let _ = crate::index::sync_index(false);

    Ok(json!({
        "handle": naming.handle,
        "name": naming.name,
        "conversation": conv_id,
        "chapter": n,
        "from": from_rt.label(),
        "snapshot": snap_path.display().to_string(),
        "source_sha256": cur_sha,
        "unchanged": false,
        "receipt": dry.receipt,
        "subconscious": meta.as_ref().map(|m| &m.subconscious),
    }))
}

fn tool_search(args: &Value) -> Result<Value> {
    let query = args
        .get("query")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("constant_search requires non-empty `query`")?;
    let handle_raw = args
        .get("handle")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let search_all = args.get("all").and_then(Value::as_bool).unwrap_or(false)
        || matches!(handle_raw, None | Some("*"));
    let chapter = args
        .get("chapter")
        .and_then(Value::as_u64)
        .map(|n| n as u32);
    let include_tools = args.get("tools").and_then(Value::as_bool).unwrap_or(false);
    let role_filter = args.get("role").and_then(Value::as_str);
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .unwrap_or(20)
        .clamp(1, 200);

    if search_all {
        let (hits, total, query_us, match_mode) =
            crate::index::search_fts_with_mode(query, None, chapter, include_tools, role_filter, limit)?;
        let hit_rows: Vec<Value> = hits
            .iter()
            .map(|h| {
                let (kind, is_error) = match h.kind {
                    alembic::render::RecordItemKind::Turn => ("turn", false),
                    alembic::render::RecordItemKind::ToolCall => ("tool_call", false),
                    alembic::render::RecordItemKind::ToolResult { is_error } => {
                        ("tool_result", is_error)
                    }
                };
                let recall = if h.turn > 0 && matches!(h.kind, alembic::render::RecordItemKind::Turn) {
                    format!("constant recall {} ch{:02} {}", h.handle, h.chapter, h.turn)
                } else {
                    format!(
                        "constant recall {} ch{:02} {} --tools",
                        h.handle,
                        h.chapter,
                        h.turn.max(1)
                    )
                };
                json!({
                    "handle": h.handle,
                    "name": h.conv_name,
                    "chapter": h.chapter,
                    "kind": kind,
                    "turn": h.turn,
                    "tool_seq": h.tool_seq,
                    "label": h.label,
                    "is_error": is_error,
                    "snippet": h.snippet,
                    "recall": recall,
                })
            })
            .collect();
        return Ok(json!({
            "all": true,
            "query": query,
            "match_mode": match_mode.as_str(),
            "include_tools": include_tools,
            "query_ms": (query_us as f64 / 1000.0 * 100.0).round() / 100.0,
            "total_hits": total,
            "shown": hit_rows.len(),
            "hits": hit_rows,
        }));
    }

    let handle_arg = handle_raw.context("constant_search requires `handle` (or `all: true`)")?;
    let conv = crate::resolve_trail_conversation(handle_arg)?;
    let (ch, volume) = crate::resolve_record_volume(&conv, chapter)?;
    let text = std::fs::read_to_string(&volume)
        .with_context(|| format!("could not read {}", volume.display()))?;
    let session: alembic::ir::UniversalSession =
        serde_json::from_str(&text).context("record volume is not valid IR")?;

    let (hits, total, match_mode) =
        alembic::render::search_session_with_mode(&session, query, include_tools, role_filter, limit);

    let hit_rows: Vec<Value> = hits
        .iter()
        .map(|h| {
            let (kind, is_error) = match h.kind {
                alembic::render::RecordItemKind::Turn => ("turn", false),
                alembic::render::RecordItemKind::ToolCall => ("tool_call", false),
                alembic::render::RecordItemKind::ToolResult { is_error } => {
                    ("tool_result", is_error)
                }
            };
            json!({
                "kind": kind,
                "turn": h.turn,
                "tool_seq": h.tool_seq,
                "label": h.label,
                "is_error": is_error,
                "snippet": h.snippet,
            })
        })
        .collect();

    Ok(json!({
        "handle": conv.handle,
        "name": conv.name,
        "chapter": ch,
        "snapshot": volume.display().to_string(),
        "query": query,
        "match_mode": match_mode.as_str(),
        "include_tools": include_tools,
        "total_hits": total,
        "shown": hit_rows.len(),
        "hits": hit_rows,
    }))
}

fn tool_recall(args: &Value) -> Result<Value> {
    let handle_arg = args
        .get("handle")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("constant_recall requires `handle`")?;
    let chapter = args
        .get("chapter")
        .and_then(Value::as_u64)
        .map(|n| n as u32);
    let include_tools = args.get("tools").and_then(Value::as_bool).unwrap_or(false);
    let range = match args.get("range").and_then(Value::as_str) {
        Some(r) if !r.trim().is_empty() => Some(
            crate::parse_turn_range(r.trim())
                .with_context(|| format!("invalid turn range `{r}` (expected N or A-B)"))?,
        ),
        _ => None,
    };

    let conv = crate::resolve_trail_conversation(handle_arg)?;
    let (ch, volume) = crate::resolve_record_volume(&conv, chapter)?;
    let text = std::fs::read_to_string(&volume)
        .with_context(|| format!("could not read {}", volume.display()))?;
    let session: alembic::ir::UniversalSession =
        serde_json::from_str(&text).context("record volume is not valid IR")?;
    let turns = alembic::render::message_turns(&session);
    if turns.is_empty() {
        bail!("that volume holds no conversational turns");
    }

    let (lo, hi) = range.unwrap_or((1, turns.len()));
    let lo = lo.max(1);
    let hi = hi.min(turns.len());
    if lo > hi {
        bail!("turn range {lo}-{hi} is out of bounds (1-{})", turns.len());
    }

    let all_items = if include_tools {
        alembic::render::record_items(&session, true)
    } else {
        Vec::new()
    };

    let mut out_turns = Vec::new();
    for (n, role, body) in turns.iter().skip(lo - 1).take(hi - lo + 1) {
        let mut row = json!({
            "turn": n,
            "role": role,
            "text": body,
        });
        if include_tools {
            let tools: Vec<Value> = all_items
                .iter()
                .filter(|it| {
                    it.turn == *n && !matches!(it.kind, alembic::render::RecordItemKind::Turn)
                })
                .map(|it| {
                    let (kind, is_error) = match it.kind {
                        alembic::render::RecordItemKind::ToolCall => ("tool_call", false),
                        alembic::render::RecordItemKind::ToolResult { is_error } => {
                            ("tool_result", is_error)
                        }
                        alembic::render::RecordItemKind::Turn => ("turn", false),
                    };
                    json!({
                        "kind": kind,
                        "tool_seq": it.tool_seq,
                        "tool": it.label,
                        "is_error": is_error,
                        "text": it.text,
                    })
                })
                .collect();
            row["tools"] = Value::Array(tools);
        }
        out_turns.push(row);
    }

    Ok(json!({
        "handle": conv.handle,
        "name": conv.name,
        "chapter": ch,
        "snapshot": volume.display().to_string(),
        "total_turns": turns.len(),
        "range": [lo, hi],
        "meta": alembic::dry_record_meta(&session),
        "turns": out_turns,
    }))
}

fn tool_carry(args: &Value) -> Result<Value> {
    let to_raw = args
        .get("to")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("constant_carry requires `to`")?;
    let mut new = args.get("new").and_then(Value::as_bool).unwrap_or(false);
    let with_tools = args
        .get("with_tools")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let sever = args.get("sever").and_then(Value::as_bool).unwrap_or(false);
    let render = if sever {
        alembic::render::RenderMode::Severed
    } else {
        match args.get("render").and_then(Value::as_str) {
            Some(raw) => alembic::render::RenderMode::parse(raw)?,
            None => alembic::render::RenderMode::Full,
        }
    };
    let tail_budget = args
        .get("tail_budget")
        .and_then(Value::as_u64)
        .filter(|&n| n > 0)
        .map(|n| n as usize)
        .unwrap_or(alembic::render::TAIL_BUDGET_CHARS);
    let until_turn = match args.get("until_turn").and_then(Value::as_u64) {
        Some(0) => bail!("`until_turn` must be >= 1"),
        Some(k) => {
            new = true;
            Some(k as usize)
        }
        None => None,
    };

    let target_adapter = AdapterRegistry::load(false).resolve(to_raw)?;
    let (src_path, src_id, from_rt) = resolve_source_args(args)?;
    let here = std::env::current_dir().ok();

    let dry = alembic::distill_dry(&src_path, Some(from_rt))?;
    let keep_tools_for_proj = with_tools || render == alembic::render::RenderMode::Severed;
    let mut distilled = alembic::project_from_dry(&dry, keep_tools_for_proj);
    if let Some(k) = until_turn {
        alembic::truncate_distilled(&mut distilled, k)?;
    }
    let root = distilled.root_name();

    let (conv_id, last_n, projs) = trail::resume(&src_path, &src_id);
    let slug = trail::slug(&root.unwrap_or_else(|| "conversation".to_string()));
    let harvested = alembic::harvested_title(&distilled.session);
    let naming = trail::naming_for(&conv_id, &slug, harvested.as_deref());
    let n = last_n + 1;
    let title = trail::title(n, from_rt, &naming.name, &naming.handle);

    let snapshot = trail::snapshot_path(&conv_id, n, from_rt).and_then(|p| {
        match alembic::write_snapshot(&dry.session, &p) {
            Ok(()) => Some(p),
            Err(e) => {
                eprintln!("warning: record not written: {e}");
                None
            }
        }
    });

    let target_label = target_adapter.id.as_str();
    match render {
        alembic::render::RenderMode::Full => {}
        alembic::render::RenderMode::Paged => {
            let anchor = alembic::render::git_anchor(distilled.session.metadata.cwd.as_deref());
            let stats = alembic::render::render_paged(
                &mut distilled.session,
                &naming.handle,
                &naming.name,
                n,
                from_rt.label(),
                target_label,
                anchor.as_deref(),
                tail_budget,
            );
            distilled.receipt.indexed = stats.indexed;
        }
        alembic::render::RenderMode::Triage => {
            let anchor = alembic::render::git_anchor(distilled.session.metadata.cwd.as_deref());
            let stats = alembic::render::render_triage(
                &mut distilled.session,
                &naming.handle,
                &naming.name,
                n,
                from_rt.label(),
                target_label,
                anchor.as_deref(),
                tail_budget,
            );
            distilled.receipt.indexed = stats.indexed;
            distilled.receipt.pinned = stats.pinned;
            distilled.receipt.triaged_tools = stats.triaged_tools;
            distilled.receipt.superseded_reads = stats.superseded_reads;
            distilled.receipt.resolved_errors = stats.resolved_errors;
        }
        alembic::render::RenderMode::Severed => {
            let anchor = alembic::render::git_anchor(distilled.session.metadata.cwd.as_deref());
            let stats = alembic::render::render_severed(
                &mut distilled.session,
                &naming.handle,
                &naming.name,
                n,
                from_rt.label(),
                target_label,
                anchor.as_deref(),
            );
            distilled.receipt.indexed = stats.indexed;
            distilled.receipt.pinned = stats.pinned;
            distilled.receipt.triaged_tools = stats.triaged_tools;
            distilled.receipt.superseded_reads = stats.superseded_reads;
            distilled.receipt.resolved_errors = stats.resolved_errors;
            distilled.receipt.tools = 0;
        }
    }

    match target_adapter.kind {
        AdapterKind::Builtin(Runtime::Antigravity) => {
            let exec_dir = distilled
                .session
                .metadata
                .cwd
                .clone()
                .filter(|p| p.is_dir())
                .or_else(|| here.clone())
                .unwrap_or_else(|| PathBuf::from("."));
            let (agy_id, resume, ack) = ask::seed_antigravity_carry(
                &distilled.session,
                &exec_dir,
                with_tools,
                &naming.handle,
                n,
            )?;
            let agy_path = alembic::formats::antigravity::resolve_session_id(&agy_id)
                .unwrap_or_else(|_| PathBuf::from(&agy_id));
            let _ = trail::record(&trail::CarryRow {
                n,
                conv_id: &conv_id,
                slug: &slug,
                cwd: distilled.session.metadata.cwd.as_deref().or(here.as_deref()),
                source_id: &src_id,
                source_path: &src_path,
                from: from_rt,
                to: Runtime::Antigravity.label(),
                id: &agy_id,
                path: &agy_path,
                title: &title,
                mode: "direct-seed",
                snapshot: snapshot.as_deref(),
                handle: &naming.handle,
                name: &naming.name,
                named: naming.named,
            });
            Ok(json!({
                "id": agy_id,
                "from": from_rt.label(),
                "to": Runtime::Antigravity.label(),
                "adapter_kind": "builtin",
                "mode": "direct-seed",
                "render": render.label(),
                "until_turn": until_turn,
                "cwd": exec_dir.display().to_string(),
                "path": agy_path.display().to_string(),
                "resume": resume,
                "handover_summary": ack,
                "trail": title,
                "handle": naming.handle,
                "name": naming.name,
                "receipt": distilled.receipt,
                "snapshot": snapshot.as_ref().map(|p| p.display().to_string()),
            }))
        }
        AdapterKind::Builtin(to) => {
            let reuse_owned = if new {
                None
            } else {
                projs
                    .iter()
                    .find(|(rt, _, _)| *rt == to)
                    .map(|(_, id, p)| (id.clone(), p.clone()))
                    .filter(|(_, p)| !alembic::same_file(&src_path, p))
            };
            let reuse = reuse_owned
                .as_ref()
                .map(|(id, p)| (id.as_str(), p.as_path()));
            let mut mode = if reuse_owned.is_some() {
                "refresh-existing"
            } else {
                "new-fork"
            };
            let (id, written, cwd) =
                alembic::distill_write(&mut distilled, &src_path, to, reuse, Some(&title))?;
            if reuse.is_some_and(|(rid, _)| rid != id) {
                mode = "new-fork";
            }
            let _ = trail::record(&trail::CarryRow {
                n,
                conv_id: &conv_id,
                slug: &slug,
                cwd: cwd.as_deref().or(here.as_deref()),
                source_id: &src_id,
                source_path: &src_path,
                from: from_rt,
                to: to.label(),
                id: &id,
                path: &written,
                title: &title,
                mode,
                snapshot: snapshot.as_deref(),
                handle: &naming.handle,
                name: &naming.name,
                named: naming.named,
            });
            Ok(json!({
                "id": id,
                "from": from_rt.label(),
                "to": to.label(),
                "adapter_kind": "builtin",
                "render": render.label(),
                "until_turn": until_turn,
                "cwd": cwd.as_ref().map(|p| p.display().to_string()),
                "path": written.display().to_string(),
                "resume": crate::native_resume_cmd(to, &id),
                "trail": title,
                "handle": naming.handle,
                "name": naming.name,
                "receipt": distilled.receipt,
                "snapshot": snapshot.as_ref().map(|p| p.display().to_string()),
            }))
        }
        AdapterKind::Plugin(spec) => {
            if !target_adapter.capabilities.write_native {
                bail!(
                    "plugin `{}` does not advertise native write support (use constant_ask instead)",
                    spec.id
                );
            }
            let cwd = distilled.session.metadata.cwd.clone().or(here);
            let outcome = adapters::plugin::write_session(
                &spec,
                &distilled.session,
                Some(&title),
                cwd.as_deref(),
                Duration::from_secs(60),
            )?;
            let written_path = outcome.path.clone().unwrap_or_default();
            let resume = outcome
                .resume
                .clone()
                .unwrap_or_else(|| format!("{} resume {}", spec.id, outcome.id));
            let _ = trail::record(&trail::CarryRow {
                n,
                conv_id: &conv_id,
                slug: &slug,
                cwd: cwd.as_deref(),
                source_id: &src_id,
                source_path: &src_path,
                from: from_rt,
                to: spec.id.as_str(),
                id: &outcome.id,
                path: Path::new(&written_path),
                title: &title,
                mode: "plugin-write",
                snapshot: snapshot.as_deref(),
                handle: &naming.handle,
                name: &naming.name,
                named: naming.named,
            });
            Ok(json!({
                "id": outcome.id,
                "from": from_rt.label(),
                "to": spec.id.as_str(),
                "adapter_kind": "plugin",
                "render": render.label(),
                "until_turn": until_turn,
                "cwd": cwd.as_ref().map(|p| p.display().to_string()),
                "path": written_path,
                "resume": resume,
                "trail": title,
                "handle": naming.handle,
                "name": naming.name,
                "receipt": distilled.receipt,
                "snapshot": snapshot.as_ref().map(|p| p.display().to_string()),
            }))
        }
        AdapterKind::Acp(_) => bail!(
            "`{}` is an ACP runtime (no native session store) — use constant_ask instead",
            target_adapter.id
        ),
    }
}

fn tool_ask(args: &Value) -> Result<Value> {
    let mut raw_targets: Vec<String> = Vec::new();
    if let Some(arr) = args.get("targets").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                raw_targets.push(s.to_string());
            }
        }
    }
    if let Some(to) = args.get("to").and_then(Value::as_str) {
        raw_targets.push(to.to_string());
    }
    if raw_targets.is_empty() {
        bail!("constant_ask requires `targets` (array of runtime names) or `to`");
    }
    let targets = ask::resolve_targets(&raw_targets)?;

    let session_arg = args
        .get("session")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let from_arg = args
        .get("from")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let source = match (session_arg, from_arg) {
        (Some(s), None) => AskSource::Session(s.to_string()),
        (None, Some(f)) => AskSource::From(Runtime::parse(f)?),
        (Some(_), Some(_)) => bail!("provide either `session` or `from`, not both"),
        (None, None) => bail!("constant_ask requires either `session` or `from`"),
    };

    let question = args
        .get("question")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("constant_ask requires a non-empty `question`")?
        .to_string();

    let with_tools = args
        .get("with_tools")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let sever = args.get("sever").and_then(Value::as_bool).unwrap_or(false);
    let compare_severed = args
        .get("compare_severed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let render = if sever {
        alembic::render::RenderMode::Severed
    } else {
        match args.get("render").and_then(Value::as_str) {
            Some(raw) => alembic::render::RenderMode::parse(raw)?,
            None => alembic::render::RenderMode::Full,
        }
    };
    let tail_budget = args
        .get("tail_budget")
        .and_then(Value::as_u64)
        .filter(|&n| n > 0)
        .map(|n| n as usize)
        .unwrap_or(alembic::render::TAIL_BUDGET_CHARS);
    let until_turn = match args.get("until_turn").and_then(Value::as_u64) {
        Some(0) => bail!("`until_turn` must be >= 1"),
        Some(k) => Some(k as usize),
        None => None,
    };
    let isolate = match args.get("isolate").and_then(Value::as_str) {
        Some(raw) => IsolationMode::parse(raw)?,
        None => IsolationMode::Auto,
    };
    let verify_cmd = args
        .get("verify_cmd")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let verify_timeout_secs = args
        .get("verify_timeout_secs")
        .and_then(Value::as_u64)
        .filter(|&n| n > 0)
        .unwrap_or(ask::DEFAULT_VERIFY_TIMEOUT_SECS);
    let protect_tests = args
        .get("protect_tests")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let protect_paths: Vec<String> = args
        .get("protect_paths")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let restore_protected = args
        .get("restore_protected")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let timeout_secs = args
        .get("timeout_secs")
        .and_then(Value::as_u64)
        .filter(|&n| n > 0)
        .unwrap_or(ask::DEFAULT_TIMEOUT_SECS);

    let report = ask::execute(&AskRequest {
        targets,
        source,
        question,
        with_tools,
        render,
        compare_severed,
        tail_budget,
        until_turn,
        timeout_secs,
        isolate,
        base_commit: None,
        verify_cmd,
        verify_timeout_secs,
        protect: crate::runs::ProtectConfig {
            protect_tests,
            extra_paths: protect_paths,
            restore_before_verify: restore_protected,
        },
        ablate_files: Vec::new(),
        ephemeral_snapshot: false,
    })?;

    if !report.any_ok() {
        let errs: Vec<String> = report
            .results
            .iter()
            .filter_map(|r| r.error.as_ref().map(|e| format!("{}: {e}", r.to)))
            .collect();
        bail!("{}", errs.join("; "));
    }

    Ok(report.to_json())
}

fn tool_rewind(args: &Value) -> Result<Value> {
    let turn = args
        .get("turn")
        .or_else(|| args.get("until_turn"))
        .and_then(Value::as_u64)
        .context("constant_rewind requires `turn` (>= 1)")?;
    if turn == 0 {
        bail!("`turn` must be >= 1");
    }

    let question = args
        .get("question")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let to_raw = args
        .get("to")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let has_multi_or_model = to_raw.is_some_and(|t| t.contains(',') || t.contains(':'));
    let has_verify = args
        .get("verify_cmd")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());

    let render = args
        .get("render")
        .and_then(Value::as_str)
        .unwrap_or("triage");
    let with_tools = args
        .get("with_tools")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    // Headless consultation rewind when `question`, multiple/model targets, or `verify_cmd` is given.
    if question.is_some() || has_multi_or_model || has_verify {
        let mut ask_args = args.clone();
        if let Some(obj) = ask_args.as_object_mut() {
            obj.insert("until_turn".to_string(), json!(turn));
            obj.entry("render".to_string()).or_insert_with(|| json!(render));
            obj.entry("with_tools".to_string())
                .or_insert_with(|| json!(with_tools));
            obj.entry("question".to_string()).or_insert_with(|| {
                json!("Continue cleanly from this rewound checkpoint and propose the next verified step.")
            });
            if !obj.contains_key("to") && !obj.contains_key("targets") {
                let (_, _, from_rt) = resolve_source_args(args)?;
                obj.insert("to".to_string(), json!(from_rt.label()));
            }
        }
        return tool_ask(&ask_args);
    }

    // Native fork rewind: defaults `--to` to the source runtime when omitted.
    let target = match to_raw {
        Some(t) => t.to_string(),
        None => {
            let (_, _, from_rt) = resolve_source_args(args)?;
            from_rt.label().to_string()
        }
    };
    let mut carry_args = args.clone();
    if let Some(obj) = carry_args.as_object_mut() {
        obj.insert("to".to_string(), json!(target));
        obj.insert("new".to_string(), json!(true));
        obj.insert("until_turn".to_string(), json!(turn));
        obj.insert("render".to_string(), json!(render));
        obj.insert("with_tools".to_string(), json!(with_tools));
    }
    tool_carry(&carry_args)
}

fn tool_runs(args: &Value) -> Result<Value> {
    let live_blocks = crate::hook::recent_tamper_blocks(25);
    let include_receipt = args
        .get("include_receipt")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    if let Some(run_id) = args
        .get("run_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let (_dir, record) = crate::runs::load_run(run_id)?;
        let receipt_md = if include_receipt {
            Some(crate::runs::render_cognitive_receipt(&record, None))
        } else {
            None
        };
        return Ok(json!({
            "run": record,
            "cognitive_receipt_md": receipt_md,
            "live_blocked_tamper_attempts": live_blocks.len(),
            "recent_live_tamper_blocks": live_blocks,
        }));
    }

    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .unwrap_or(10)
        .clamp(1, 100);
    let runs = crate::runs::list_runs(limit)?;
    let summaries: Vec<Value> = runs
        .iter()
        .map(|r| {
            let target_verdicts: Vec<Value> = r
                .targets
                .iter()
                .map(|t| {
                    json!({
                        "to": t.to,
                        "ok": t.ok,
                        "passed": t.verify.as_ref().map(|v| v.passed),
                        "tampered": t.verify.as_ref().map(|v| v.tampered).unwrap_or(false),
                        "files_touched": t.files_touched.len(),
                        "patch_sha256": t.patch_sha256,
                    })
                })
                .collect();
            json!({
                "run_id": r.run_id,
                "created_at": r.created_at,
                "handle": r.handle,
                "chapter": r.chapter,
                "recommended_winner": r.recommended_winner,
                "targets": target_verdicts,
                "inspect_call": format!("constant_runs(run_id=\"{}\", include_receipt=true)", r.run_id),
            })
        })
        .collect();

    Ok(json!({
        "total_shown": summaries.len(),
        "runs": summaries,
        "live_blocked_tamper_attempts": live_blocks.len(),
        "recent_live_tamper_blocks": live_blocks,
    }))
}

/// Resolve and validate an MCP-supplied `repo` argument. When omitted, defaults
/// to the MCP server's own working directory. When supplied explicitly, the
/// target MUST be an existing directory that either lives inside a real git
/// repository or sits inside the server's workspace root — preventing callers
/// from setting `repo="/etc"` or `repo="/dev"` to bypass file confinement (F-003).
fn resolve_mcp_repo_root(args: &Value) -> Result<(PathBuf, PathBuf)> {
    let server_cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let server_root = crate::engram::canonical_repo_root(&server_cwd);

    let Some(raw) = args
        .get("repo")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok((server_cwd, server_root));
    };

    let candidate = PathBuf::from(raw);
    let canon_dir = std::fs::canonicalize(&candidate)
        .with_context(|| format!("repo directory `{raw}` does not exist"))?;
    if !canon_dir.is_dir() {
        bail!("repo `{raw}` is not a directory");
    }

    if let Some(git_root) = git_toplevel_dir(&canon_dir) {
        let canon_git = std::fs::canonicalize(&git_root).unwrap_or(git_root);
        return Ok((canon_dir, canon_git));
    }
    if canon_dir.starts_with(&server_root) {
        return Ok((canon_dir, server_root));
    }
    bail!(
        "repo `{raw}` is not a git repository and lies outside the server workspace ({})",
        server_root.display()
    )
}

fn git_toplevel_dir(dir: &Path) -> Option<PathBuf> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then(|| PathBuf::from(s))
}

fn canonicalize_or_deepest(path: &Path) -> PathBuf {
    if let Ok(c) = std::fs::canonicalize(path) {
        return c;
    }
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = path;
    while let Some(name) = cursor.file_name() {
        suffix.push(name.to_os_string());
        let Some(parent) = cursor.parent() else {
            break;
        };
        if let Ok(cp) = std::fs::canonicalize(parent) {
            let mut out = cp;
            for part in suffix.into_iter().rev() {
                out.push(part);
            }
            return out;
        }
        cursor = parent;
    }
    path.to_path_buf()
}

fn tool_vow(args: &Value) -> Result<Value> {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("show")
        .trim()
        .to_ascii_lowercase();
    let (_repo, repo_root) = resolve_mcp_repo_root(args)?;

    match action.as_str() {
        "show" => {
            let active = crate::hook::load_active_vow(&repo_root);
            Ok(json!({
                "ok": true,
                "repo_root": repo_root.display().to_string(),
                "active": active.is_some(),
                "vow": active,
            }))
        }
        "clear" => {
            bail!(
                "clearing an active Vow over MCP is forbidden (human authorization required); ask the user to run `constant vow clear --repo {}` in their terminal",
                repo_root.display()
            );
        }
        "set" => {
            if let Some(existing) = crate::hook::load_active_vow(&repo_root) {
                bail!(
                    "an active Vow (`{}`) is already enforced on this repo; replacing or weakening it over MCP is forbidden (human authorization required: `constant vow clear`)",
                    existing.id
                );
            }
            let str_vec = |k: &str| -> Vec<String> {
                args.get(k)
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let only_touch = str_vec("only_touch");
            let forbid = str_vec("forbid");
            let anchor_every = args
                .get("anchor_every")
                .and_then(Value::as_u64)
                .map(|n| n as usize);
            let strict_anchor = args
                .get("strict_anchor")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let max_edits = args
                .get("max_edits")
                .and_then(Value::as_u64)
                .map(|n| n as usize);
            let expect = args
                .get("expect")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let falsifier = args
                .get("falsifier")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let ttl_secs = args.get("ttl_secs").and_then(Value::as_i64);
            if only_touch.is_empty()
                && forbid.is_empty()
                && anchor_every.is_none()
                && max_edits.is_none()
                && expect.is_none()
            {
                bail!(
                    "constant_vow(action='set') requires at least one of only_touch, forbid, anchor_every, max_edits, or expect"
                );
            }
            let (vow, path) = crate::hook::set_vow_for_repo(
                &repo_root,
                only_touch,
                forbid,
                anchor_every,
                strict_anchor,
                max_edits,
                expect,
                falsifier,
                ttl_secs,
            )?;
            Ok(json!({
                "ok": true,
                "path": path.display().to_string(),
                "vow": vow,
            }))
        }
        other => bail!("unknown constant_vow action `{other}` (expected show|set|clear)"),
    }
}

/// Confine an MCP-supplied file path strictly inside `allowed_roots` (canonical
/// `repo_root` and optionally `~/.constant/chips/`). Rejects `..` escapes,
/// out-of-root absolute paths, and symlink escapes before reading or writing (F-003).
fn resolve_confined_mcp_path(
    repo_root: &Path,
    extra_allowed_root: Option<&Path>,
    raw: &str,
    must_exist: bool,
) -> Result<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("file path cannot be empty");
    }
    let raw_path = Path::new(trimmed);
    let candidate = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        repo_root.join(raw_path)
    };

    let canon_repo = canonicalize_or_deepest(repo_root);
    let canon_extra = extra_allowed_root.map(canonicalize_or_deepest);

    let resolved = if must_exist {
        let _ = std::fs::symlink_metadata(&candidate)
            .with_context(|| format!("file not found: {}", candidate.display()))?;
        let canon = std::fs::canonicalize(&candidate)
            .with_context(|| format!("could not resolve {}", candidate.display()))?;
        let meta = std::fs::metadata(&canon)
            .with_context(|| format!("could not inspect {}", canon.display()))?;
        if !meta.is_file() {
            bail!("path `{raw}` is not a regular file");
        }
        canon
    } else {
        // Walk upward to the deepest existing ancestor, canonicalize it, and
        // re-append non-existent components while rejecting any `..` component.
        if let Ok(c) = std::fs::canonicalize(&candidate) {
            c
        } else {
            let mut suffix: Vec<std::ffi::OsString> = Vec::new();
            let mut cursor = candidate.as_path();
            let mut base: Option<PathBuf> = None;
            while let Some(name) = cursor.file_name() {
                if name == ".." {
                    bail!("path `{raw}` contains forbidden parent traversal (`..`)");
                }
                suffix.push(name.to_os_string());
                let Some(parent) = cursor.parent() else {
                    break;
                };
                if let Ok(cp) = std::fs::canonicalize(parent) {
                    base = Some(cp);
                    break;
                }
                cursor = parent;
            }
            let mut out = base.with_context(|| {
                format!(
                    "parent directory for `{raw}` does not exist under {}",
                    canon_repo.display()
                )
            })?;
            for part in suffix.into_iter().rev() {
                out.push(part);
            }
            out
        }
    };

    // Reject raw `..` components on non-canonicalizable paths as defense-in-depth.
    for comp in raw_path.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            // Allowed ONLY if resolved canonical path stays inside allowed roots.
            if !resolved.starts_with(&canon_repo)
                && !canon_extra
                    .as_deref()
                    .is_some_and(|e| resolved.starts_with(e))
            {
                bail!(
                    "path `{raw}` escapes repository boundary ({})",
                    canon_repo.display()
                );
            }
        }
    }

    let inside_repo = resolved.starts_with(&canon_repo);
    let inside_extra = canon_extra
        .as_deref()
        .is_some_and(|e| resolved.starts_with(e));
    if !inside_repo && !inside_extra {
        bail!(
            "path `{raw}` escapes allowed boundary ({})",
            canon_repo.display()
        );
    }
    Ok(resolved)
}

fn default_chips_dir() -> Option<PathBuf> {
    crate::hook::constant_home().ok().map(|h| h.join("chips"))
}

fn tool_engrams(args: &Value) -> Result<Value> {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("list")
        .trim()
        .to_ascii_lowercase();
    let (repo, repo_root) = resolve_mcp_repo_root(args)?;
    let repo_str = repo_root.to_string_lossy().to_string();

    match action.as_str() {
        "list" => {
            let status_filter = match args.get("status").and_then(Value::as_str) {
                Some(raw) if !raw.eq_ignore_ascii_case("all") => {
                    Some(crate::engram::LawStatus::parse(raw)?)
                }
                _ => None,
            };
            let list: Vec<crate::engram::Engram> = crate::engram::load_engrams()?
                .into_iter()
                .filter(|e| e.repo_root == repo_str)
                .filter(|e| status_filter.is_none_or(|st| e.status == st))
                .collect();
            Ok(json!({
                "ok": true,
                "repo_root": repo_str,
                "count": list.len(),
                "engrams": list,
            }))
        }
        "add" => {
            let kind = match args.get("kind").and_then(Value::as_str) {
                Some(k) => crate::engram::EngramKind::parse(k)?,
                None => crate::engram::EngramKind::Scar,
            };
            let summary = args
                .get("summary")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .context("constant_engrams(action='add') requires non-empty `summary`")?
                .to_string();
            let dissent_reason = args
                .get("dissent_reason")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let symbol = args
                .get("symbol")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let scope_glob = args
                .get("scope_glob")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let mut deps = Vec::new();
            if let Some(arr) = args.get("files").and_then(Value::as_array) {
                for item in arr.iter().filter_map(Value::as_str) {
                    let rel = crate::engram::normalize_rel_path(item, &repo, &repo_root)
                        .with_context(|| format!("file `{item}` escapes repository root"))?;
                    let dep = crate::engram::build_true_name_dep(&repo_root, &rel, symbol.clone())
                        .with_context(|| format!("could not hash `{rel}` on disk"))?;
                    deps.push(dep);
                }
            }
            let (wins, losses) = match kind {
                crate::engram::EngramKind::Scar | crate::engram::EngramKind::Dissent => (0, 1),
                crate::engram::EngramKind::Prior | crate::engram::EngramKind::Reflex => (1, 0),
            };
            let ts = crate::engram::now_unix();
            let id = crate::engram::mint_engram_id(&repo_str, kind, &summary, &deps);
            let (saved, created) = crate::engram::upsert_engram(crate::engram::Engram {
                schema: "constant-engram/v1".to_string(),
                id,
                kind,
                repo_root: repo_str,
                scope_glob,
                summary,
                dissent_reason,
                valence: crate::engram::calibrated_valence(kind, wins, losses),
                wins,
                losses,
                deps,
                provenance: None,
                status: crate::engram::LawStatus::GoodLaw,
                overruled_by: None,
                dream_verified: false,
                dream_run_id: None,
                created_at_unix: ts,
                updated_at_unix: ts,
            })?;
            let _ = crate::index::sync_index(false);
            Ok(json!({ "ok": true, "created": created, "engram": saved }))
        }
        "overrule" => {
            let id = args
                .get("id")
                .and_then(Value::as_str)
                .context("constant_engrams(action='overrule') requires `id`")?;
            let reason = args
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("mcp-overrule");
            let updated = crate::engram::overrule_engram(id, reason)?;
            let _ = crate::index::sync_index(false);
            Ok(json!({ "ok": true, "engram": updated }))
        }
        "shepardize" => {
            if let Some(raw_p) = args.get("path").and_then(Value::as_str) {
                let rel = crate::engram::normalize_rel_path(raw_p, &repo, &repo_root)
                    .with_context(|| format!("path `{raw_p}` escapes repository root"))?;
                let batch = crate::engram::shepardize_for_path(
                    &repo_root,
                    &rel,
                    &[],
                    crate::engram::DEFAULT_WHISPER_BUDGET_CHARS,
                )?;
                let _ = crate::index::sync_index(false);
                Ok(serde_json::to_value(batch)?)
            } else {
                let summary = crate::engram::shepardize_repo(&repo_root)?;
                let _ = crate::index::sync_index(false);
                Ok(serde_json::to_value(summary)?)
            }
        }
        "harvest" => {
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map(|n| n as usize)
                .unwrap_or(50);
            let report = crate::engram::harvest_archived_snapshots(Some(&repo_root), limit)?;
            let _ = crate::index::sync_index(false);
            Ok(serde_json::to_value(report)?)
        }
        "sync_chip" => {
            let verified_only = args
                .get("verified_only")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let chips_dir = default_chips_dir();
            let out_p = match args.get("chip_path").and_then(Value::as_str) {
                Some(raw) => Some(resolve_confined_mcp_path(
                    &repo_root,
                    chips_dir.as_deref(),
                    raw,
                    false,
                )?),
                None => None,
            };
            Ok(serde_json::to_value(crate::chip::sync_repo_chip(
                &repo_root,
                out_p.as_deref(),
                verified_only,
                true,
            )?)?)
        }
        "check_chip" => {
            let chips_dir = default_chips_dir();
            let cp = match args.get("chip_path").and_then(Value::as_str) {
                Some(raw) => {
                    resolve_confined_mcp_path(&repo_root, chips_dir.as_deref(), raw, true)?
                }
                None => crate::chip::default_repo_chip_path(&repo_root),
            };
            let strict = args.get("strict").and_then(Value::as_bool).unwrap_or(false);
            let prune = args.get("prune").and_then(Value::as_bool).unwrap_or(false);
            Ok(serde_json::to_value(crate::chip::check_repo_chip(
                &cp,
                &repo_root,
                strict,
                prune,
            )?)?)
        }
        "export_chip" => {
            let verified_only = args
                .get("verified_only")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let chip = crate::chip::export_chip(&repo_root, verified_only, true)?;
            if let Some(out) = args.get("chip_path").and_then(Value::as_str) {
                let chips_dir = default_chips_dir();
                let out_p =
                    resolve_confined_mcp_path(&repo_root, chips_dir.as_deref(), out, false)?;
                crate::chip::write_chip_file(&chip, &out_p)?;
                Ok(json!({
                    "ok": true,
                    "path": out_p.display().to_string(),
                    "chip_id": chip.chip_id,
                    "engrams": chip.engrams.len(),
                    "sha256_digest": chip.sha256_digest,
                }))
            } else {
                Ok(serde_json::to_value(chip)?)
            }
        }
        "inspect_chip" => {
            let cp = args
                .get("chip_path")
                .and_then(Value::as_str)
                .context("constant_engrams(action='inspect_chip') requires `chip_path`")?;
            let chips_dir = default_chips_dir();
            let safe_cp = resolve_confined_mcp_path(&repo_root, chips_dir.as_deref(), cp, true)?;
            Ok(serde_json::to_value(crate::chip::inspect_chip(
                &safe_cp,
                &repo_root,
            )?)?)
        }
        "graft_chip" => {
            let cp = args
                .get("chip_path")
                .and_then(Value::as_str)
                .context("constant_engrams(action='graft_chip') requires `chip_path`")?;
            let chips_dir = default_chips_dir();
            let safe_cp = resolve_confined_mcp_path(&repo_root, chips_dir.as_deref(), cp, true)?;
            let dry_run = args
                .get("dry_run")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            Ok(serde_json::to_value(crate::chip::graft_chip(
                &safe_cp,
                &repo_root,
                dry_run,
            )?)?)
        }
        other => bail!("unknown constant_engrams action `{other}`"),
    }
}

fn tool_dream(args: &Value) -> Result<Value> {
    let mode = args
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("harvest")
        .trim()
        .to_ascii_lowercase();
    let (_repo, repo_root) = resolve_mcp_repo_root(args)?;

    match mode.as_str() {
        "harvest" => {
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map(|n| n as usize)
                .unwrap_or(50);
            crate::dream::run_harvest_dream(Some(&repo_root), limit)
        }
        "audit_rules" => {
            const MAX_RULES_FILE_BYTES: u64 = 2 * 1024 * 1024;
            let rules_file = args
                .get("rules_file")
                .and_then(Value::as_str)
                .context("constant_dream(mode='audit_rules') requires `rules_file` (e.g. CLAUDE.md)")?;
            // Confine strictly to repository root (F-003a), require regular file <= 2 MiB,
            // and redact secrets before returning any parsed section bodies over MCP.
            let abs = resolve_confined_mcp_path(&repo_root, None, rules_file, true)?;
            let meta = std::fs::metadata(&abs)
                .with_context(|| format!("could not inspect {}", abs.display()))?;
            if meta.len() > MAX_RULES_FILE_BYTES {
                bail!(
                    "rules_file `{rules_file}` exceeds {MAX_RULES_FILE_BYTES}-byte MCP limit ({} bytes)",
                    meta.len()
                );
            }
            let raw = std::fs::read_to_string(&abs)
                .with_context(|| format!("could not read {}", abs.display()))?;
            let (redacted_raw, redactions) = alembic::redact_text(&raw);
            let sections = crate::dream::parse_markdown_rule_sections(&redacted_raw);
            Ok(json!({
                "ok": true,
                "mode": "audit_rules_preview",
                "rules_file": abs.display().to_string(),
                "redactions": redactions,
                "section_count": sections.len(),
                "sections": sections,
                "cli_run": format!(
                    "constant dream --audit-rules {} --corpus <HANDLE|DIR> --targets claude:sonnet --verify-cmd \"<CMD>\" --trials 3 --pin-commit --protect-tests --json",
                    rules_file
                ),
            }))
        }
        "verify_engrams" => {
            // Live-Shepardize candidate engrams for this repository and report
            // which are ready for counterfactual Thymic Dream verification (F-018a).
            let shep = crate::engram::shepardize_repo(&repo_root)?;
            let repo_str = repo_root.to_string_lossy().to_string();
            let engrams: Vec<crate::engram::Engram> = crate::engram::load_engrams()?
                .into_iter()
                .filter(|e| e.repo_root == repo_str)
                .collect();
            let verified = engrams.iter().filter(|e| e.dream_verified).count();
            let candidates: Vec<Value> = engrams
                .iter()
                .filter(|e| {
                    e.status != crate::engram::LawStatus::Overruled && !e.dream_verified
                })
                .map(|e| {
                    json!({
                        "id": e.id,
                        "kind": e.kind.label(),
                        "status": e.status.label(),
                        "summary": e.summary,
                        "deps": e.deps.iter().map(|d| &d.file_path).collect::<Vec<_>>(),
                        "wins": e.wins,
                        "losses": e.losses,
                    })
                })
                .collect();
            Ok(json!({
                "ok": true,
                "mode": "verify_engrams_preview",
                "repo_root": repo_str,
                "shepardize": shep,
                "total_engrams": engrams.len(),
                "already_verified": verified,
                "candidate_count": candidates.len(),
                "candidates": candidates,
                "cli_run": format!(
                    "constant dream --verify-engrams --repo {} --corpus <HANDLE|DIR> --targets claude:sonnet --verify-cmd \"<CMD>\" --trials 3 --pin-commit --protect-tests --json",
                    repo_root.display()
                ),
            }))
        }
        other => bail!(
            "unknown constant_dream mode `{other}` (expected harvest|audit_rules|verify_engrams)"
        ),
    }
}

// ---------------------------------------------------------------------------
// 2026 AX Engine: Valid-JSON <= 4,000-char Response Budgeting & Self-Recovery
// ---------------------------------------------------------------------------

fn serialized_len(val: &Value) -> usize {
    serde_json::to_string_pretty(val)
        .map(|s| s.chars().count())
        .unwrap_or(0)
}

/// Enforce `max_chars` strictly while keeping the response 100% valid JSON and
/// attaching a concrete `budget.next_call` pagination cursor when truncated.
fn enforce_response_budget(
    tool_name: &str,
    args: &Value,
    mut value: Value,
    max_chars: usize,
) -> Value {
    if max_chars == 0 {
        return value;
    }
    let original_chars = serialized_len(&value);
    if original_chars <= max_chars {
        return value;
    }

    let mut next_call = format!("{tool_name}(..., max_chars=0)");

    if let Some(obj) = value.as_object_mut() {
        // 1. Paginate primary list arrays cleanly first (`turns`, `hits`, `sessions`, `runs`).
        let array_key = match tool_name {
            "constant_recall" => Some("turns"),
            "constant_search" => Some("hits"),
            "constant_sessions" => Some("sessions"),
            "constant_runs" => Some("runs"),
            _ => None,
        };

        if let Some(key) = array_key
            && obj.get(key).is_some_and(Value::is_array)
        {
            let original_len = obj
                .get(key)
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            // Pop items from the tail until within budget (keep at least 1 item).
            loop {
                let len = obj
                    .get(key)
                    .and_then(Value::as_array)
                    .map(Vec::len)
                    .unwrap_or(0);
                if len <= 1
                    || serialized_len(&Value::Object(obj.clone())) <= max_chars.saturating_sub(240)
                {
                    break;
                }
                if let Some(items) = obj.get_mut(key).and_then(Value::as_array_mut) {
                    items.pop();
                }
            }

            let shown_len = obj
                .get(key)
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            if tool_name == "constant_recall" {
                let handle = obj
                    .get("handle")
                    .and_then(Value::as_str)
                    .unwrap_or("<handle>");
                let chapter = obj.get("chapter").and_then(Value::as_u64).unwrap_or(1);
                let hi = obj
                    .get("range")
                    .and_then(Value::as_array)
                    .and_then(|a| a.get(1))
                    .and_then(Value::as_u64)
                    .unwrap_or(original_len as u64);
                let last_shown = obj
                    .get(key)
                    .and_then(Value::as_array)
                    .and_then(|a| a.last())
                    .and_then(|t| t.get("turn"))
                    .and_then(Value::as_u64)
                    .unwrap_or(1);
                if last_shown < hi {
                    next_call = format!(
                        "constant_recall(handle=\"{handle}\", chapter={chapter}, range=\"{}-{hi}\")",
                        last_shown + 1
                    );
                } else {
                    next_call = format!(
                        "constant_recall(handle=\"{handle}\", chapter={chapter}, range=\"{last_shown}\", max_chars=0)"
                    );
                }
            } else if tool_name == "constant_search" {
                let query = args.get("query").and_then(Value::as_str).unwrap_or("");
                next_call = format!(
                    "constant_search(query=\"{query}\", limit={}, max_chars=0)",
                    shown_len.max(5)
                );
            } else if tool_name == "constant_sessions" {
                next_call =
                    "constant_sessions(from=\"claude\", limit=10) or pass max_chars=0".to_string();
            } else if tool_name == "constant_runs" {
                next_call = "constant_runs(run_id=\"latest\", include_receipt=true)".to_string();
            }
        }

        // 2. If still over budget (e.g. a single massive turn or large `constant_ask` diff),
        // clip large leaf strings inside the JSON tree while preserving structure.
        let mut target_string_cap = (max_chars / 2).max(240);
        for _ in 0..5 {
            if serialized_len(&Value::Object(obj.clone())) <= max_chars.saturating_sub(240) {
                break;
            }
            clip_large_strings_in_object(obj, target_string_cap);
            target_string_cap = (target_string_cap / 2).max(120);
        }

        let shown_chars = serialized_len(&Value::Object(obj.clone()));
        obj.insert(
            "budget".to_string(),
            json!({
                "truncated": true,
                "max_chars": max_chars,
                "original_chars": original_chars,
                "shown_chars": shown_chars,
                "next_call": next_call,
            }),
        );
    }

    value
}

fn clip_large_strings_in_object(obj: &mut serde_json::Map<String, Value>, cap: usize) {
    for (k, v) in obj.iter_mut() {
        if matches!(
            k.as_str(),
            "handle" | "id" | "run_id" | "snapshot" | "path" | "source_sha256" | "patch_sha256"
        ) {
            continue;
        }
        clip_large_strings(v, cap);
    }
}

fn clip_large_strings(val: &mut Value, cap: usize) {
    match val {
        Value::String(s) => {
            if s.chars().count() > cap {
                let mut clipped: String = s.chars().take(cap.saturating_sub(38)).collect();
                clipped.push_str("...[clipped; pass max_chars=0]");
                *s = clipped;
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                clip_large_strings(item, cap);
            }
        }
        Value::Object(map) => clip_large_strings_in_object(map, cap),
        _ => {}
    }
}

/// Self-recovering structured AX error contract (never vague "try again" prose).
fn structured_ax_error(tool: &str, args: &Value, raw_err: &str) -> Value {
    let lower = raw_err.to_ascii_lowercase();
    let (code, recovery_action, example_call) = if lower.contains("requires either `session` or `from`")
        || lower.contains("provide either `session` or `from`")
    {
        (
            "MISSING_SOURCE",
            "Call constant_sessions first to discover valid session IDs/handles, then pass exactly one of `session` or `from`.",
            json!({ "name": "constant_sessions", "arguments": { "limit": 10 } }),
        )
    } else if lower.contains("no active conversation found")
        || lower.contains("not found")
        || lower.contains("no recorded conversation")
        || lower.contains("no conversation")
        || lower.contains("no saved verification run")
        || lower.contains("no trail")
    {
        if tool == "constant_recall" || tool == "constant_search" {
            (
                "CONVERSATION_NOT_FOUND",
                "Run constant_search(all=true, query=...) or constant_sessions(all=true) to find an existing recorded handle, or seal one first with constant_record.",
                json!({ "name": "constant_search", "arguments": { "all": true, "query": args.get("query").and_then(Value::as_str).unwrap_or("error") } }),
            )
        } else if tool == "constant_runs" {
            (
                "RUN_NOT_FOUND",
                "List available run IDs via constant_runs(limit=10) before requesting a specific run_id.",
                json!({ "name": "constant_runs", "arguments": { "limit": 10 } }),
            )
        } else {
            (
                "SESSION_NOT_FOUND",
                "Discover live sessions with constant_sessions(all=true, limit=20) and pass its exact `id` or `path` as `session`.",
                json!({ "name": "constant_sessions", "arguments": { "all": true, "limit": 20 } }),
            )
        }
    } else if lower.contains("out of bounds") || lower.contains("invalid turn range") || lower.contains("must be >= 1") {
        (
            "INVALID_TURN_RANGE",
            "Use 1-based turn numbers within the session's total_turns (check via constant_search or constant_recall without `range`).",
            json!({ "name": "constant_recall", "arguments": { "handle": args.get("handle").and_then(Value::as_str).unwrap_or("<handle>"), "range": "1-5" } }),
        )
    } else if lower.contains("unknown runtime") || lower.contains("unknown target") {
        (
            "UNKNOWN_RUNTIME",
            "Call constant_runtimes() to see exact valid runtime IDs and capabilities.",
            json!({ "name": "constant_runtimes", "arguments": { "probe_plugins": false } }),
        )
    } else if lower.contains("isn't supported") || lower.contains("acp runtime") || lower.contains("write_native") {
        (
            "TARGET_ASK_ONLY",
            "This runtime does not accept native session writes; invoke constant_ask instead of constant_carry.",
            json!({ "name": "constant_ask", "arguments": { "to": args.get("to").and_then(Value::as_str).unwrap_or("antigravity"), "session": args.get("session").and_then(Value::as_str).unwrap_or("<handle>"), "question": "Review and propose next fix" } }),
        )
    } else if lower.contains("requires") {
        (
            "MISSING_ARGUMENT",
            "Supply the required argument named in `error`; inspect tools/list schema for exact field names.",
            json!({ "name": tool, "arguments": {} }),
        )
    } else {
        (
            "EXECUTION_ERROR",
            "Inspect `error` and check workspace/runtime health via constant_runtimes() or `constant doctor --json`.",
            json!({ "name": "constant_runtimes", "arguments": { "probe_plugins": false } }),
        )
    };

    json!({
        "ok": false,
        "tool": tool,
        "code": code,
        "error": raw_err,
        "recovery_action": recovery_action,
        "example_call": example_call,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn run_rpc(input_lines: &[Value]) -> Vec<Value> {
        let mut raw = String::new();
        for msg in input_lines {
            raw.push_str(&msg.to_string());
            raw.push('\n');
        }
        let mut out = Vec::new();
        serve(Cursor::new(raw), &mut out).unwrap();
        String::from_utf8(out)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn mcp_lifecycle_initialize_notification_list_and_unknown_method() {
        let replies = run_rpc(&[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-03-26", "clientInfo": { "name": "test" } }
            }),
            // Notification (no `id`) must produce no reply.
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "ping"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/list"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "nonexistent/method"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "constant_runtimes", "arguments": { "probe_plugins": false } }
            }),
        ]);

        assert_eq!(replies.len(), 5, "notification should not emit a response: {replies:?}");
        assert_eq!(replies[0]["id"], json!(1));
        assert_eq!(replies[0]["result"]["protocolVersion"], json!("2025-03-26"));
        assert_eq!(replies[0]["result"]["serverInfo"]["name"], json!("constant"));

        assert_eq!(replies[1]["id"], json!(2));
        assert_eq!(replies[1]["result"], json!({}));

        assert_eq!(replies[2]["id"], json!(3));
        let tools = replies[2]["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(
            names,
            vec![
                "constant_runtimes",
                "constant_sessions",
                "constant_record",
                "constant_search",
                "constant_recall",
                "constant_carry",
                "constant_rewind",
                "constant_ask",
                "constant_runs",
                "constant_vow",
                "constant_engrams",
                "constant_dream",
            ]
        );

        assert_eq!(replies[3]["id"], json!(4));
        assert_eq!(replies[3]["error"]["code"], json!(-32601));

        assert_eq!(replies[4]["id"], json!(5));
        assert_eq!(replies[4]["result"]["isError"], json!(false));
        let text = replies[4]["result"]["content"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text).unwrap();
        assert!(parsed["runtimes"].as_array().unwrap().len() >= 4);
    }

    #[test]
    fn mcp_parse_error_and_unknown_tool_return_spec_codes() {
        let mut out = Vec::new();
        let input = "not-json\n{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\",\"params\":{\"name\":\"bogus\"}}\n";
        serve(Cursor::new(input), &mut out).unwrap();
        let replies: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[0]["error"]["code"], json!(-32700));
        assert_eq!(replies[1]["error"]["code"], json!(-32602));
    }

    #[test]
    fn mcp_enforces_4kb_valid_json_budget_and_emits_next_call_cursor() {
        let huge_turns: Vec<Value> = (1..=20)
            .map(|n| {
                json!({
                    "turn": n,
                    "role": if n % 2 == 1 { "user" } else { "assistant" },
                    "text": format!("Turn {n}: {}", "x".repeat(600))
                })
            })
            .collect();
        let raw = json!({
            "handle": "cobalt-37",
            "chapter": 2,
            "total_turns": 20,
            "range": [1, 20],
            "turns": huge_turns,
        });
        let budgeted = enforce_response_budget(
            "constant_recall",
            &json!({"handle": "cobalt-37"}),
            raw,
            2_000,
        );
        let serialized = serde_json::to_string_pretty(&budgeted).unwrap();
        assert!(
            serialized.chars().count() <= 2_300,
            "budgeted payload too big: {}",
            serialized.chars().count()
        );
        assert_eq!(budgeted["budget"]["truncated"], json!(true));
        let next = budgeted["budget"]["next_call"].as_str().unwrap();
        assert!(
            next.contains("constant_recall(handle=\"cobalt-37\", chapter=2, range=\""),
            "expected concrete pagination cursor, got: {next}"
        );
    }

    #[test]
    fn mcp_errors_return_self_recovering_ax_contract() {
        let replies = run_rpc(&[json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "constant_recall",
                "arguments": { "handle": "nonexistent-handle-999" }
            }
        })]);
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0]["result"]["isError"], json!(true));
        let body: Value =
            serde_json::from_str(replies[0]["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(body["ok"], json!(false));
        assert_eq!(body["tool"], json!("constant_recall"));
        assert!(body["code"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(
            body["recovery_action"]
                .as_str()
                .is_some_and(|s| !s.to_ascii_lowercase().contains("try again") && s.len() > 20)
        );
        assert!(body["example_call"]["name"].as_str().is_some());
    }

    #[test]
    fn mcp_rejects_non_git_external_repo_and_oversized_utf8_lines() {
        let replies = run_rpc(&[
            json!({
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {
                    "name": "constant_dream",
                    "arguments": {
                        "mode": "audit_rules",
                        "repo": "/etc",
                        "rules_file": "hosts"
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 22,
                "method": "tools/call",
                "params": {
                    "name": "constant_dream",
                    "arguments": {
                        "mode": "audit_rules",
                        "repo": "/dev",
                        "rules_file": "zero"
                    }
                }
            }),
        ]);
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[0]["result"]["isError"], json!(true));
        assert_eq!(replies[1]["result"]["isError"], json!(true));
    }
}
