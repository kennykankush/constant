<h1 align="center">Constant</h1>

<p align="center">
  <strong>One unedited memory. Multiple brains. Zero telephone game.</strong>
</p>

<p align="center">
  <img alt="status: alpha" src="https://img.shields.io/badge/status-alpha-f59e0b?style=flat-square">
  <img alt="built with Rust" src="https://img.shields.io/badge/built%20with-Rust-b7410e?style=flat-square&logo=rust&logoColor=white">
  <img alt="MCP + ACP + Plugins" src="https://img.shields.io/badge/protocols-MCP%20%2B%20ACP%20%2B%20Plugins-111827?style=flat-square">
  <img alt="local first" src="https://img.shields.io/badge/local--first-no%20API%20proxy-10b981?style=flat-square">
  <img alt="license: MIT" src="https://img.shields.io/badge/license-MIT-2563eb?style=flat-square">
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#multi-mind-ask">Multi-Mind Ask</a> ·
  <a href="#native-mcp-server">MCP Server</a> ·
  <a href="#the-dry-master-record">Dry Master</a> ·
  <a href="#counterfactual-replay">Replay</a> ·
  <a href="#universal-runtimes">Runtimes</a> ·
  <a href="#carry">Carry</a> ·
  <a href="#trust-boundary">Trust Boundary</a> ·
  <a href="#optional-terminal-host">Terminal Host</a>
</p>

Constant is local-first continuity and differential verification infrastructure
for coding agents. It seals a live conversation — turns, redacted tool calls,
tool outputs, receipt, SHA-256, and runtime/git metadata — into one unedited
**Dry Master** record and re-amps it across independent coding runtimes:
**Codex**, **Claude Code**, **OpenCode**, any **ACP** agent, and external
`constant-adapter-*` plugins (including local models via Ollama/vLLM), with
**Gemini** as a read-only source.

No API proxy. No cloud account. No lossy summary telephone game.

```text
Same unedited Dry Master.
Different runtimes, models, and toolchains.
See where independent brains agree — and where they diverge.
```

> Read [`VISION.md`](VISION.md) for the full design rationale ("Studio Re-Amping")
> and [Trust Boundary](#trust-boundary) before using Constant on sensitive
> sessions.

## What It Does

1. **Parallel Multi-Mind Consultation (`constant ask`)** — Feed one frozen,
   unedited conversation (including `--with-tools` error traces) into one or
   multiple runtimes simultaneously (`--to codex,claude,opencode`), isolate each
   in its own ephemeral `git worktree`, capture their answers and net patch
   diffs, and compute a deterministic zero-LLM divergence report.
2. **Native Stdio MCP Server (`constant mcp`)** — Drop Constant directly into
   Claude Code, Codex, OpenCode, Cursor, Windsurf, Cline, or Goose as a
   zero-dependency MCP server exposing 7 in-process tools (`constant_ask`,
   `constant_record`, `constant_search`, `constant_recall`, `constant_carry`,
   `constant_sessions`, `constant_runtimes`).
3. **The Dry Master Record (`record` · `search` · `recall` · `purge`)** — Seal
   idempotent, SHA-256-fingerprinted snapshots under `~/.constant/snapshots/`
   (safe for `PreCompact` / `SessionEnd` hooks), search prose and tool traffic
   deterministically with zero LLM calls, recall exact verbatim turns by
   `chNN·turn` address, and atomically expunge snapshots/ledger rows with
   `constant purge`.
4. **Counterfactual Replay (`constant replay`)** — Replay archived Dry Masters
   (handles, snapshots, or an entire corpus directory) from Turn K across
   candidate runtimes or models in parallel, optionally pinning worktrees to the
   exact historical `git_commit`, and emit an auditable comparative benchmark
   report.
5. **Native Session Carry (`constant carry`)** — Materialize any conversation
   into another runtime's native session format so a human or agent can resume
   it natively (`claude -r`, `codex resume`, `opencode -s`).

## Install

### macOS (Homebrew — recommended)

```bash
brew tap kennykankush/constant https://github.com/kennykankush/constant
brew install kennykankush/constant/constant
constant --version
constant doctor
```

### Linux x86_64 / macOS (curl installer)

```bash
curl -fsSL https://raw.githubusercontent.com/kennykankush/constant/main/scripts/install.sh | sh
constant --version
constant doctor
```

### Build from source (Rust 1.94+)

```bash
cargo install --git https://github.com/kennykankush/constant --locked
```

Or from a local checkout:

```bash
cargo install --path . --locked
```

## Multi-Mind Ask

Consult a single runtime or fan out across multiple independent runtimes on the
exact same frozen Dry Master chapter:

```bash
# Single runtime consultation
constant ask --to claude --session "$CODEX_THREAD_ID" \
  --question "Review this migration plan for hidden failure modes." --json

# Parallel multi-mind consultation with git worktree isolation + divergence
constant ask --to codex,claude,opencode --session "$CLAUDE_CODE_SESSION_ID" \
  --with-tools --isolate worktree \
  --question "Find the root cause of ECONNRESET and propose a minimal patch." --json

# Long question via stdin (never exposed in child argv)
constant ask --to codex,opencode --session cobalt-37 \
  --with-tools --question - < prompt.txt --json
```

How isolation works (`--isolate`):

| Mode | Behavior |
|---|---|
| `auto` *(default)* | `worktree` for multi-target runs inside a git repo; `none` for single target |
| `worktree` | Creates one RAII-guarded detached `git worktree` per target, mirrors uncommitted tracked edits as a temporary detached baseline, captures each runtime's net `files_touched` and unified `patch_diff`, and deletes every worktree unconditionally on exit |
| `readonly` | Injects verified read-only flags (`codex exec -s read-only`, `claude --permission-mode plan`, plugin `readonly: true`; ACP auto-cancels permission prompts) |
| `none` | Runs directly in the conversation's working directory |

Multi-target `--json` output includes `results[]` (per-runtime answer, session,
resume command, receipt, `files_touched`, `patch_diff`, timing) plus a
deterministic zero-LLM `divergence` block (`shared_references`,
`unique_references_by_target`, `files_touched_by_target`, `patches_differ`, and
a one-line `summary`).

## Native MCP Server

Register Constant once so any MCP-capable coding agent can call it natively
without shelling out:

```bash
constant integration mcp-config         # print copy-paste configs for all hosts
constant integration mcp-config --json  # machine-readable client snippets
```

Quick setup per host:

```bash
# Claude Code
claude mcp add constant -- constant mcp

# Codex
codex mcp add constant -- constant mcp
```

Generic MCP client config (Cursor, Windsurf, Cline, Goose, `.mcp.json`):

```json
{
  "mcpServers": {
    "constant": {
      "command": "constant",
      "args": ["mcp"]
    }
  }
}
```

Tools exposed by `constant mcp`:

- `constant_runtimes` — inspect built-in, ACP, and plugin runtimes + capabilities
- `constant_sessions` — discover local sessions across stores
- `constant_record` — seal an idempotent Dry Master snapshot
- `constant_search` — deterministic lexical search across turns and tool traffic
- `constant_recall` — verbatim turn/range (+ optional `--tools`) recall
- `constant_carry` — materialize a native projection in a target runtime
- `constant_ask` — single or parallel multi-mind consultation with isolation & divergence

You can also install Constant's bundled agent guide (`constant --skill`) into
each runtime's skills directory:

```bash
constant integration install all        # claude, codex, opencode
constant integration                    # check installed status
```

## The Dry Master Record

Every `carry`, `ask`, and `record` seals a **Dry Master** volume at
`~/.constant/snapshots/<conversation>/chNN-from-<runtime>.json` (atomic
temp+fsync+rename, owner-only `0o700` vault). Unlike native projections, the Dry
Master **always** keeps full redacted tool calls and outputs, a persisted
`CarryReceipt`, the source file's `source_sha256`, and a subconscious stamp
(runtime, model, platform version, git branch/commit) under
`metadata.extra["constant"]` (`schema: "constant/v2"`).

```bash
# Seal a Dry Master without writing any target runtime store (idempotent by sha256)
constant record --session "$CLAUDE_CODE_SESSION_ID" --json

# Deterministic zero-LLM lexical search returning exact recall addresses
constant search cobalt-37 "norway yaml" --json
constant search cobalt-37 "ECONNRESET" --tools --json

# Read exact turns (and attached redacted tool traffic) back verbatim
constant recall cobalt-37 ch04 12
constant recall cobalt-37 ch04 3-9 --tools --json

# List, audit, restore, or move records across machines
constant snapshots --all --full
constant audit cobalt-37
constant restore <snapshot> --to claude
constant pack cobalt-37 && constant unpack cobalt-37.constant-pack.json

# Enterprise retention / compliance expungement (Constant vault & ledger only)
constant purge cobalt-37 --dry-run
constant purge --match-sha a1b2c3d4 --json
constant purge --older-than 30 --json
```

## Counterfactual Replay

Benchmark models, prompts, or harnesses on real archived conversations instead
of synthetic toys:

```bash
# Replay every archived Dry Master in ./eval-corpus/ right before the final user turn
constant replay \
  --corpus ./eval-corpus/ \
  --targets codex,claude,opencode \
  --with-tools \
  --isolate worktree \
  --out replay-report.json

# Replay a single conversation from Turn 6 pinned to its recorded git commit
constant replay \
  --corpus cobalt-37 \
  --turn 6 \
  --targets claude,ollama-qwen \
  --pin-commit \
  --json
```

In `--turn auto` mode (when `--question` is omitted), Constant truncates right
before the last user turn, replays that exact verbatim user prompt against every
candidate target in parallel, records the original runtime's actual reply as
`baseline_answer`, and writes an atomic JSON report with per-target success
rates, latencies, patch counts, and divergence counts.

## Universal Runtimes

Inspect every runtime Constant can drive on this machine:

```bash
constant runtimes --json
```

Constant connects to runtimes across three tiers:

1. **Built-in native codecs** (zero-config, cannot be hijacked by `PATH`):
   - **Codex CLI** (`read`, `write`, `ask:native`, validated `0.167.x`)
   - **Claude Code** (`read`, `write`, `ask:native`, validated `2.1.x`)
   - **OpenCode** (`read`, `write`, `ask:native`, `acp`, validated `2.x` via `--standalone` and `1.18.x`)
   - **Gemini CLI** (`read` only, validated `0.50.x`; never writes `~/.gemini`)
2. **ACP Execution Bus (`~/.constant/runtimes.json` or `$CONSTANT_RUNTIMES`)**:
   Configure any Agent Client Protocol (JSON-RPC 2.0 over stdio) agent — Zed/JetBrains
   ecosystem agents, `opencode acp`, Gemini ACP, custom enterprise agents — and
   consult them via `constant ask`, `constant replay`, or `constant mcp`.
   Headless ACP runs automatically cancel `session/request_permission` prompts.
   ```json
   {
     "runtimes": [
       { "name": "opencode-acp", "kind": "acp", "command": "opencode", "args": ["acp"] }
     ]
   }
   ```
3. **External Plugins (`constant-adapter-<name>`)**:
   Drop any executable named `constant-adapter-<slug>` into `~/.constant/adapters/`
   or on `$PATH` implementing the 4-verb JSON-over-stdio contract (`manifest`,
   `read`, `write`, `ask`). See
   [`examples/constant-adapter-openai-compat.py`](examples/constant-adapter-openai-compat.py)
   for a zero-dependency reference adapter supporting Ollama, vLLM, DeepSeek,
   OpenRouter, and any OpenAI-compatible API.

## Carry

Move a conversation into another runtime's native session store so you (or an
agent) can resume it natively:

```bash
constant sessions --json
constant carry --from codex --to claude --dry-run --json
constant carry --from codex --to claude
# carried -> claude session <id>
# carried 14 turns · dropped 6 tool events · 2 redactions
# resume with: claude -r <id>
```

Options:

- `--session PATH|ID|HANDLE|NAME` — target a specific thread directly
- `--with-tools` — include redacted, size-capped tool calls and results
- `--new` — fork a new target projection instead of refreshing the paired copy
- `--render paged [--tail CHARS]` — compact head card + indexed history +
  verbatim tail (older turns stay verbatim in the Dry Master via `recall`)
- `constant export --session <id> [--out FILE]` — export distilled, redacted
  neutral IR

## Trust Boundary

Constant does not claim native shared memory between runtimes. It reads local
session files, redacts secrets, seals a Dry Master, and writes new Constant-owned
projections or feeds the unedited Dry Master over ACP/plugin stdio.

What Constant writes:

- `~/.constant/trail.jsonl` (guarded by exclusive `flock` on `.trail.lock`),
  `~/.constant/snapshots/` (`0o700`), `~/.constant/cache/`
- Native projections when `carry`, `restore`, or built-in `ask` runs:
  - `~/.claude/projects/<cwd-slug>/<id>.jsonl` and `~/.claude/history.jsonl`
  - `~/.codex/sessions/YYYY/MM/DD/rollout-…jsonl`, `~/.codex/session_index.jsonl`,
    and `~/.codex/state_5.sqlite`
  - OpenCode store strictly through `opencode [session] import` (never direct SQLite writes)
- **Never** overwrites original source sessions; **never** writes `~/.gemini`.
- **All writes are atomic** (temp sibling + `fsync` + `rename`).
- **Redaction** covers API keys, GitHub/Slack/AWS tokens, private keys, JWTs,
  auth headers, password/token assignments, and email addresses across prose and
  nested tool payloads. Reasoning traces are never carried. Redaction is defense
  in depth, not a guarantee — do not cross a trust boundary with a thread the
  target runtime should not read.
- **`constant purge`** deletes strictly inside `~/.constant/snapshots/` and
  rewrites `~/.constant/trail.jsonl` atomically; it never touches native runtime
  stores.

## Optional Terminal Host & Interactive Explorer

Constant also retains its optional interactive terminal modes for human browsing
and live PTY switching:

- `constant trail` — interactive 4-level TUI explorer (conversations → chapters
  with Dry Master metadata → turns + `Tab` tool toggle + live search → verbatim
  viewer). Pass `--plain` for non-interactive output.
- `constant sessions` / `constant resume` — interactive session picker and
  re-host launcher (`--plain` / `--json` / `--list` for scripts).
- `constant host [codex|claude|opencode]` — pass-through PTY host with live
  prefix switching (`Ctrl-B c/x/o` switch, `Ctrl-B t` chapter graph, `Ctrl-B H`
  handover, `Ctrl-B :` command line, `Ctrl-B d` quit).

## Rust Library & Development

Constant ships both a binary (`src/main.rs`) and a reusable Rust library crate
(`src/lib.rs`) exposing `constant::alembic`, `constant::adapters`,
`constant::ask`, `constant::mcp`, `constant::replay`, `constant::purge`,
`constant::trail`, and `constant::runtime`.

```bash
cargo test --all                            # unit + isolated CLI integration tests
cargo clippy --all-targets -- -D warnings   # CI gate (zero warnings)
cargo build --release
```

The low-level Codex/Claude session codecs and base neutral IR are vendored from
[transession](https://github.com/inmzhang/transession) (MIT; see
`src/alembic/LICENSE.transession`).

## License

MIT.
