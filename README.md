<h1 align="center">Constant</h1>

<p align="center">
  <strong>Portable agent cognition.</strong><br/>
  Seal one unedited Dry Master. Rewind before bad turns, triage past compaction cliffs, and verify across every coding harness.
</p>

<p align="center">
  <img alt="status: alpha" src="https://img.shields.io/badge/status-alpha-f59e0b?style=flat-square">
  <img alt="built with Rust" src="https://img.shields.io/badge/built%20with-Rust-b7410e?style=flat-square&logo=rust&logoColor=white">
  <img alt="MCP + ACP + Plugins" src="https://img.shields.io/badge/protocols-MCP%20%2B%20ACP%20%2B%20Plugins-111827?style=flat-square">
  <img alt="local first" src="https://img.shields.io/badge/local--first-no%20API%20proxy-10b981?style=flat-square">
  <img alt="license: MIT" src="https://img.shields.io/badge/license-MIT-2563eb?style=flat-square">
</p>

<p align="center">
  <a href="https://constant.sh">constant.sh</a> ·
  <a href="https://constant.sh/llms.txt">llms.txt</a> ·
  <a href="#for-agents-30-second-setup">For Agents (MCP)</a> ·
  <a href="#multi-mind-ask">Multi-Mind Ask</a> ·
  <a href="#the-dry-master-record">Dry Master</a> ·
  <a href="#counterfactual-replay">Replay</a> ·
  <a href="#universal-runtimes">Runtimes</a> ·
  <a href="#trust-boundary">Trust Boundary</a>
</p>

Constant is local-first **portable agent cognition** — flight recorder,
trajectory rewind, anti-compaction projection, and `Model × Harness`
verification for coding agents. It seals a live conversation (turns, redacted
tool calls, failing tool outputs, receipt, source SHA-256, and runtime/git
metadata) into one unedited **Dry Master** record and re-amps it across
independent coding agent harnesses: **Codex**, **Claude Code**, **OpenCode**,
**Antigravity (`agy`)**, any **ACP** agent, and external `constant-adapter-*`
plugins (including local models via Ollama/vLLM), with legacy **Gemini CLI**
kept as a read-only source.

No API proxy. No cloud account. No lossy summary telephone game.

```text
record   -> seal one immutable, redacted Dry Master (SHA-256 + receipt)
rewind   -> slice cleanly to Turn K and fork fresh before a bad turn
triage   -> pin constraints & failing tools; collapse passing log bloat
ask      -> race Model × Harness cells in isolated worktrees + --verify-cmd
replay   -> benchmark archived cognition against recorded commits
```

> **Agent reading this repo?** Fetch the full machine-readable manual at
> [`constant.sh/llms-full.txt`](https://constant.sh/llms-full.txt), inspect the
> bundled guide in [`skills/constant/SKILL.md`](skills/constant/SKILL.md), or
> run `constant --skill`. Read [`VISION.md`](VISION.md) for the Studio
> Re-Amping architecture.

## Why Agents Need Constant

Diff-only review plugins only see `git diff` or a single reply; memory MCPs
compress threads into lossy vector snippets. Neither preserves the multi-turn
constraints, rejected designs, and failing tool traces that actually explain
why code looks the way it does.

| Situation inside a coding agent | Constant primitive | What comes back |
|---|---|---|
| Stuck after 2 attempts or pre-PR audit | `constant_ask` / `constant ask --to claude:sonnet,claude:opus,codex:o3 --with-tools --isolate worktree --verify-cmd "cargo test" --json` | Parallel answers across `harness:model` cells on the exact same frozen thread, isolated worktree `patch_diff`s, objective `verify` pass/fail outcomes, and zero-LLM `divergence` JSON |
| Long thread hitting the compaction cliff / context rot | `constant carry --to <rt> --with-tools --render triage --json` (or `constant ask --render triage`) | Anti-compaction projection: pins Turn 1 + constraint turns verbatim, rescues earlier failing tool errors, collapses bulky passing tool outputs into `constant recall` pointers (full Dry Master stays untouched) |
| Agent hallucinated or went off the rails at Turn K | `constant rewind <handle> --turn K [--to <rt>] [--question ...]` (or `--until-turn K` on `carry`/`ask`) | Fresh native fork or headless consultation cleanly truncated after Turn K without thinning the sealed Dry Master or overwriting existing projections |
| Context compacted; forgot why a decision was made | `constant_search` + `constant_recall` (`--tools`) | Deterministic zero-LLM lexical hits and exact verbatim turns + redacted tool outputs by `chNN·turn` address |
| Need passive capture before compaction | `constant record --session <id> --json` | Idempotent `constant/v2` Dry Master snapshot keyed by `source_sha256` (no target store touched) |
| Hand off a live session to another runtime | `constant_carry` / `constant carry --to <rt> --json` | Native target session id, structured receipt, and exact resume command (`claude -r`, `codex resume`, `opencode -s`) |
| Evaluate models × harnesses on real threads | `constant replay --corpus <dir> --targets claude:sonnet,codex:o3 --pin-commit --verify-cmd "cargo test" --out report.json` | Counterfactual replay from Turn K against recorded git commits, original `baseline_answer`, objective `verify_passed`/`verify_failed` tallies, and divergence summary |
| Compliance or secret-leak cleanup | `constant purge <handle\|--match-sha\|--older-than> --json` | Atomic vault snapshot deletion + `flock`-guarded ledger rewrite (native stores untouched) |

## For Agents: 30-Second Setup

### 1. Install the binary

```bash
# macOS (Homebrew — recommended)
brew tap kennykankush/constant https://github.com/kennykankush/constant
brew install kennykankush/constant/constant

# Linux x86_64 / macOS (standalone installer)
curl -fsSL https://raw.githubusercontent.com/kennykankush/constant/main/scripts/install.sh | sh

# From source (Rust 1.94+)
cargo install --git https://github.com/kennykankush/constant --locked
```

### 2. Connect the native stdio MCP server (`constant mcp`)

Constant ships a zero-dependency JSON-RPC 2.0 stdio MCP server exposing 7
in-process tools directly to Claude Code, Codex, OpenCode, Cursor, Windsurf,
Cline, Goose, or any MCP host:

```bash
# Claude Code
claude mcp add constant -- constant mcp

# Codex
codex mcp add constant -- constant mcp

# Antigravity (agy)
agy mcp add constant constant mcp

# Print copy-paste snippets for OpenCode, Cursor, and generic hosts
constant integration mcp-config
constant integration mcp-config --json
```

Generic `.mcp.json` / `.cursor/mcp.json`:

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

**7 MCP tools exposed in-process:**

| MCP Tool | Purpose |
|---|---|
| `constant_ask` | Consult 1 or N runtimes or `harness:model` pairs in parallel on one frozen Dry Master (`targets[]`, `with_tools`, `render`, `until_turn`, `isolate`, `verify_cmd`, `timeout_secs`) |
| `constant_record` | Seal an idempotent Dry Master snapshot (`source_sha256`, full redacted tools, subconscious stamp) |
| `constant_search` | Zero-LLM lexical search across turns and tool calls/outputs, returning exact recall coordinates |
| `constant_recall` | Read verbatim turns and paired redacted tool traffic by handle, chapter, and turn range |
| `constant_carry` | Materialize a native resumable projection in `codex`, `claude`, `opencode`, or a `write_native` plugin (`with_tools`, `render: full\|paged\|triage`, `until_turn`) |
| `constant_sessions` | Discover local sessions across stores linked to Constant handles |
| `constant_runtimes` | Inspect built-in codecs, configured ACP agents, and discovered `constant-adapter-*` plugins |

### 3. Install the bundled agent skill (optional CLI fallback)

```bash
constant integration install all        # installs into claude, codex, opencode skill folders
constant integration                    # verify installed skill versions
constant --skill                        # print the built-in agent guide
```

## Multi-Mind Ask

Consult one runtime or fan out concurrently across multiple independent runtimes
from the exact same frozen Dry Master chapter:

```bash
# Single runtime consultation
constant ask --to claude --session "$CODEX_THREAD_ID" \
  --question "Review this migration plan for hidden failure modes." --json

# Parallel multi-mind + harness:model matrix with worktree isolation & objective test scoring
constant ask --to claude:sonnet,claude:opus,codex:o3,antigravity \
  --session "$CLAUDE_CODE_SESSION_ID" \
  --with-tools --render triage --isolate worktree \
  --verify-cmd "cargo test" \
  --question "Find the root cause of ECONNRESET and propose a minimal patch." --json

# Rewind a thread back to Turn 6 (before a hallucination or compaction cliff) and fork fresh
constant rewind cobalt-37 --turn 6 --to claude --render triage --with-tools

# Long question via stdin (never exposed in child argv)
constant ask --to codex,opencode --session cobalt-37 \
  --with-tools --question - < prompt.txt --json
```

Isolation modes (`--isolate`):

| Mode | Behavior |
|---|---|
| `auto` *(default)* | `worktree` for multi-target runs inside a git repo; `none` for single target |
| `worktree` | Creates one RAII-guarded detached `git worktree` per target, mirrors live uncommitted tracked changes as a temporary detached baseline, captures each target's net `files_touched` and unified `patch_diff`, and deletes every worktree unconditionally on exit |
| `readonly` | Injects verified read-only flags (`codex exec -s read-only`, `claude --permission-mode plan`, plugin `readonly: true`; ACP auto-cancels permission prompts) |
| `none` | Runs directly in the conversation's working directory |

Multi-target `--json` response shape:

```json
{
  "ok": true,
  "all_ok": true,
  "multi": true,
  "handle": "cobalt-37",
  "trail": "ch02",
  "isolation": "worktree",
  "targets": ["codex", "claude", "opencode"],
  "results": [
    {
      "to": "codex",
      "ok": true,
      "answer": "...",
      "files_touched": ["src/auth.rs"],
      "patch_diff": "...",
      "elapsed_ms": 4210
    }
  ],
  "divergence": {
    "targets_succeeded": 3,
    "targets_failed": 0,
    "answers_identical": false,
    "shared_references": ["src/auth.rs"],
    "unique_references_by_target": {
      "codex": ["src/session.rs"],
      "claude": ["Cargo.toml"]
    },
    "patches_differ": true,
    "summary": "3/3 answered · divergent answers · 1 shared file ref(s) · worktree patches differ"
  }
}
```

## The Dry Master Record

Every `carry`, `ask`, and `record` seals a **Dry Master** volume at
`~/.constant/snapshots/<conversation>/chNN-from-<runtime>.json` (atomic
temp + `fsync` + rename, owner-only `0o700` vault). Unlike native projections,
the Dry Master **always** keeps full redacted tool calls and outputs (up to
64 KB per output), a persisted `CarryReceipt`, `source_sha256`, and a
subconscious stamp (runtime, model, platform version, git branch/commit) under
`metadata.extra["constant"]` (`schema: "constant/v2"`).

```bash
# Seal a Dry Master without touching any target store (idempotent by sha256)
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

# Atomic retention / compliance expungement (Constant vault & ledger only)
constant purge cobalt-37 --dry-run --json
constant purge --match-sha a1b2c3d4 --json
constant purge --older-than 30 --json
```

## Counterfactual Replay

Benchmark models, prompts, or harnesses on real archived conversations instead
of synthetic toys:

```bash
# Replay every archived Dry Master in ./eval-corpus/ across harness:model cells with objective scoring
constant replay \
  --corpus ./eval-corpus/ \
  --targets claude:sonnet,claude:opus,codex:o3 \
  --with-tools \
  --render triage \
  --isolate worktree \
  --verify-cmd "cargo test" \
  --out replay-report.json

# Replay a single conversation from Turn 6 pinned to its recorded git commit
constant replay \
  --corpus cobalt-37 \
  --turn 6 \
  --targets claude,antigravity \
  --pin-commit \
  --json
```

In `--turn auto` mode (when `--question` is omitted), Constant truncates right
before the final user turn, replays that exact verbatim prompt across every
candidate target in parallel, records the original runtime's actual reply as
`baseline_answer`, optionally scores every target's worktree with `--verify-cmd`
before cleanup, and writes an atomic JSON benchmark report with per-target
success counts, latencies, patch counts, `verify_passed`/`verify_failed` tallies,
and divergence rates.

## Universal Runtimes

Inspect every runtime Constant can drive on this machine:

```bash
constant runtimes --json
```

Constant connects to runtimes across three tiers:

1. **Built-in native codecs** (zero-config, never hijackable by `PATH`):
   - **Codex CLI** (`read`, `write`, `ask:native` — validated `0.167.x`)
   - **Claude Code** (`read`, `write`, `ask:native` — validated `2.1.x`)
   - **OpenCode** (`read`, `write`, `ask:native`, `acp` — validated `2.x` via `--standalone` and `1.18.x`)
   - **Antigravity (`agy`)** (`read`, `ask:native` via `agy --input-format stream-json` + `--mode plan --sandbox` for `--isolate readonly`, `acp` via `agy acp`, `integration` MCP/skill — validated `1.5.x`)
   - **Gemini CLI** (`read` only — legacy compat, validated `0.50.x`; never writes `~/.gemini`)
2. **ACP Execution Bus (`~/.constant/runtimes.json` or `$CONSTANT_RUNTIMES`)**:
   Configure any Agent Client Protocol (JSON-RPC 2.0 over stdio) agent —
   `opencode acp`, Zed/JetBrains ecosystem agents, Gemini ACP, custom enterprise
   agents — and consult them via `constant ask`, `constant replay`, or
   `constant mcp`. Headless ACP runs cancel `session/request_permission` prompts
   automatically.
   ```json
   {
     "runtimes": [
       { "name": "opencode-acp", "kind": "acp", "command": "opencode", "args": ["acp"] }
     ]
   }
   ```
3. **External Plugins (`constant-adapter-<name>`)**:
   Drop any executable named `constant-adapter-<slug>` into
   `~/.constant/adapters/` or on `$PATH` implementing the 4-verb JSON-over-stdio
   contract (`manifest`, `read`, `write`, `ask`). See
   [`examples/constant-adapter-openai-compat.py`](examples/constant-adapter-openai-compat.py)
   for a zero-dependency adapter for Ollama, vLLM, DeepSeek, OpenRouter, and any
   OpenAI-compatible endpoint.

## Carry

Materialize a conversation into another runtime's native session store so a
human or agent can resume it natively:

```bash
constant sessions --json
constant carry --from codex --to claude --dry-run --json
constant carry --from codex --to claude
# carried -> claude session <id>
# carried 14 turns · dropped 6 tool events · 2 redactions
# resume with: claude -r <id>
```

Options: `--session PATH|ID|HANDLE|NAME`, `--with-tools`, `--new`,
`--render full|paged|triage [--tail CHARS]`, `--until-turn K`, and
`constant export --session <id> [--out FILE]`. Use `constant rewind <HANDLE> --turn K`
for one-command trajectory time-travel.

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
- **Originals are seeds, never targets.** Source sessions are never overwritten;
  `~/.gemini` is never written.
- **All writes are atomic** (temp sibling + `fsync` + `rename`).
- **Redaction** covers API keys, GitHub/Slack/AWS tokens, PEM private keys,
  JWTs, auth headers, password/token assignments, and email addresses across
  prose and nested tool payloads. Reasoning traces never cross runtimes.
- **`constant purge`** deletes strictly inside `~/.constant/snapshots/` and
  atomically rewrites `~/.constant/trail.jsonl`; it never touches native runtime
  stores.

## Optional Terminal Host & Interactive Explorer

Constant keeps its interactive terminal modes working for human inspection and
live PTY switching:

- `constant trail` — 4-level TUI explorer (conversations → chapters with Dry
  Master metadata → turns + `Tab` tool toggle + live search → verbatim viewer;
  `--plain` for scripts).
- `constant sessions` / `constant resume` — interactive session picker and
  re-host launcher (`--plain` / `--json` / `--list` for scripts).
- `constant host [codex|claude|opencode]` — pass-through PTY host with live
  prefix switching (`Ctrl-B c/x/o` switch, `Ctrl-B t` trail graph, `Ctrl-B H`
  handover, `Ctrl-B :` command line, `Ctrl-B d` quit).

## Rust Library & Development

Constant ships both a binary (`src/main.rs`) and a reusable Rust library crate
(`src/lib.rs`) exposing `constant::alembic`, `constant::adapters`,
`constant::ask`, `constant::mcp`, `constant::replay`, `constant::purge`,
`constant::trail`, `constant::integration`, and `constant::runtime`.

```bash
cargo test --all                            # 193 tests (lib unit + isolated CLI integration)
cargo clippy --all-targets -- -D warnings   # CI gate (zero warnings)
cargo build --release
```

The low-level Codex/Claude session codecs and base neutral IR are vendored from
[transession](https://github.com/inmzhang/transession) (MIT; see
`src/alembic/LICENSE.transession`).

## License

MIT.
