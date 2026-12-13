<h1 align="center">Constant</h1>

<p align="center">
  <strong>One shared memory across every coding agent.</strong><br/>
  Install once (<kbd>constant init</kbd>). Now Claude Code, Codex, OpenCode, and Antigravity can search past sessions verbatim in milliseconds, switch CLIs mid-refactor, survive compaction, and test hard fixes in isolated git worktrees—locally, with secrets redacted.
</p>

<p align="center">
  <img alt="version: 0.16.3" src="https://img.shields.io/badge/version-0.16.3-111827?style=flat-square">
  <img alt="built with Rust" src="https://img.shields.io/badge/built%20with-Rust-b7410e?style=flat-square&logo=rust&logoColor=white">
  <img alt="MCP + ACP + Plugins" src="https://img.shields.io/badge/protocols-MCP%20%2B%20Hooks%20%2B%20ACP%20%2B%20Plugins-111827?style=flat-square">
  <img alt="local first" src="https://img.shields.io/badge/local--first-SQLite%20FTS5%20%2B%20no%20proxy-10b981?style=flat-square">
  <img alt="license: MIT" src="https://img.shields.io/badge/license-MIT-2563eb?style=flat-square">
</p>

<p align="center">
  <a href="https://constant.sh">constant.sh</a> ·
  <a href="https://constant.sh/docs">Docs</a> ·
  <a href="https://constant.sh/llms.txt">llms.txt</a> ·
  <a href="https://constant.sh/llms-full.txt">llms-full.txt</a> ·
  <a href="#for-agents-30-second-setup">30-Second Setup</a> ·
  <a href="#subconscious-cognitive-kernel">Hooks &amp; Memory</a> ·
  <a href="#multi-mind-ask--tamper-proof-apply">Verify &amp; Apply</a> ·
  <a href="#1-command-relay--compiler-triage-v2">Handoff &amp; Relay</a> ·
  <a href="#the-dry-master--sqlite-fts5-memory">Search &amp; Archive</a> ·
  <a href="#trust-boundary">Trust Boundary</a>
</p>

## What it actually feels like

You don't need to memorize CLI flags. Run `constant init` once, then just talk to your coding agent normally:

```text
You (in Antigravity or Codex):
> How did Claude and I set up the staging VM and deploy CLI last month? Check Constant.

What your agent does automatically over local MCP ($0, zero LLM summaries):
  1. constant_sessions(from="claude")          -> found 3 Claude threads (2,116 turns · 42 MB)
  2. constant_search(query="staging vm cli")   -> SQLite FTS5 · 0.4ms · hits at T530, T1645
  3. constant_recall(range="530-546")          -> pulled 17 exact turns verbatim · secrets redacted

Agent:
Found it in your Claude session (basalt-57, turns 530–546). You deployed with
AZURE_CONFIG_DIR=~/.azure-staging against rg-staging-01, hit AADSTS50197 on
tenant login, and fixed it with --tenant. Original Claude logs untouched.
```

Most AI memory tools summarize past sessions into lossy bullet points that drop the exact flags, errors, and commands you need weeks later. Constant saves your full redacted session once locally (a **Dry Master**), indexes it in SQLite FTS5, and lets **Claude Code**, **Codex**, **OpenCode**, **Antigravity (`agy`)**, **ACP** agents, and custom plugins read, continue, or verify it without a cloud account or API proxy.

Zero LLM calls on `init`, `hook`, `record`, `index`, `search`, `recall`, `carry`, `relay`, `vow`, `engrams`, `dream --harvest`, `chip`, or `apply`.

## Four everyday problems Constant solves

| Everyday problem | What Constant does | Key command / MCP tool |
|---|---|---|
| **Forgot what another agent built weeks ago** | Search sealed chapters with SQLite FTS5, then check native sessions for unrecorded evidence and recall the exact turns | `constant search --all <query> --tools` · `constant sessions --all --contains <query> --coverage --json` |
| **Hit a 5-hour rate limit or `/compact` cliff** | Hands off your active thread + live git diff to another CLI (`claude`, `codex`, `opencode`, `antigravity`), trimming stale reads and fixed errors; hooks auto-restore context after `/compact` | `constant relay codex` · `constant carry --to antigravity` · `constant rewind --turn K` |
| **Agent stuck in a loop or cheating on tests** | Races rival models—or a fresh context stripped of prior excuses—in throwaway git worktrees, catches test-file tampering (`TAMPERED`), and lands the verified winner | `constant rescue --verify-cmd "cargo test"` · `constant ask --protect-tests` · `constant apply latest` |
| **Stale `CLAUDE.md` rules and scope drift** | Learns real build/test failures as file-bound warnings that go dormant when their supporting files change incompatibly (shareable via `.constant/chip.json`), locks allowed paths live before edits, and A/B tests `CLAUDE.md` sections against real unit tests | `constant vow set --only ...` · `constant chip sync` · `constant dream --audit-rules CLAUDE.md` |

<details>
<summary>All 14 CLI commands at a glance</summary>

```text
init     -> 1-command setup: wires MCP, SKILL.md, lifecycle hooks & FTS5 across installed CLIs
search   -> sub-millisecond SQLite FTS5 search across every saved session (--all)
recall   -> read exact verbatim turns & redacted tool traces by handle and turn range
record   -> seal an immutable, secret-redacted Dry Master snapshot (SHA-256 + receipt)
carry    -> hand off a session into codex, claude, opencode, antigravity (agy), or plugins
relay    -> 1-command rate-limit handoff with trimmed context + live git status
rewind   -> fork cleanly back to Turn K before a bad turn without thinning the archive
ask      -> race models/harnesses in parallel detached git worktrees with --protect-tests
rescue   -> 1-command loop breaker: strips prior rationalizations in an isolated worktree
apply    -> land the verified untampered winner + PR-ready Cognitive Receipt
vow      -> live <5ms PreToolUse scope locks (allowed paths, forbidden paths, edit caps)
engrams  -> file-bound failure warnings verified against SHA-256 hashes (can reactivate on exact restoration)
chip     -> ~1 KB Git-tracked team lockfile (.constant/chip.json: sync, CI check --strict)
dream    -> $0 warning harvester + multi-trial CLAUDE.md rule audit (KEEP / BLOAT / HARMFUL)
```

</details>

> **Agent reading this repo?** Fetch
> [`constant.sh/llms.txt`](https://constant.sh/llms.txt) or
> [`constant.sh/llms-full.txt`](https://constant.sh/llms-full.txt), inspect
> [`skills/constant/SKILL.md`](skills/constant/SKILL.md), or run
> `constant --skill`. Read [`VISION.md`](VISION.md) for the Studio Re-Amping
> architecture and [`AUDIT.md`](AUDIT.md) for the security & reliability audit.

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

### 2. One-command agentic ignition (`constant init`)

Wire every installed coding harness (**Claude Code**, **Codex CLI**, **Antigravity (`agy`)**, and **OpenCode**) in one atomic, idempotent, fully reversible command — zero manual JSON hand-editing:

```bash
constant init --dry-run            # preview exact files and hooks without writing
constant init                      # wire MCP + SKILL.md + hash-stable hooks + FTS5 ($0 cost)
constant init --guard-tests        # also enable fail-closed live PreToolUse test protection
constant doctor                    # verify runtimes, hooks, fail-closed guards, and FTS5 index
constant init --uninstall          # cleanly remove only Constant entries, keeping user config
```

Configure autonomic rules anytime without invalidating Codex's hash-pinned `/hooks` trust:

```bash
constant policy --protect-tests on         # toggle live test-integrity guard in ~/.constant/policy.json
constant unlock tests/auth.test.ts --once  # grant a single-use audited exemption when updating tests
```

### 3. Native stdio MCP server (`constant mcp` — 12 token-budgeted tools)

Run `constant mcp` locally to work with private history. The public server at
`https://constant.sh/mcp` serves documentation only. Both expose the agent guide
as `constant://skill.md`. After upgrading, refresh the installed guide with
`constant integration install all --json` and reconnect older MCP clients.

The local server exposes **12 in-process tools** with a **`<= 4,000`-char default response budget** (pass `max_chars: 0` for uncapped or follow `budget.next_call`) and **self-recovering structured AX errors** (`{ ok: false, code, error, recovery_action, example_call }`):

```bash
# Manual snippets for Cursor, Windsurf, Cline, Goose, or custom hosts:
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

**12 MCP tools exposed in-process:**

| MCP Tool | Purpose |
|---|---|
| `constant_ask` | Race 1 or N runtimes, `harness:model` cells, or a Severed Innie (`sever`, `compare_severed`) in parallel on one frozen Dry Master (`targets[]`, `with_tools`, `render`, `until_turn`, `isolate`, `verify_cmd`, `protect_tests`, `protect_paths`, `restore_protected`, `timeout_secs`) |
| `constant_rewind` | Time-travel a thread back to 1-based Turn K and fork fresh (or consult headlessly from Turn K) without thinning the sealed Dry Master |
| `constant_runs` | List saved verification runs or inspect `run_id: "latest"` with its PR-ready Cognitive Receipt, SHA-256 tamper verdict, token telemetry, and live `PreToolUse` `blocked_tamper_attempts` |
| `constant_vow` | Show or set task boundaries. Clearing an active vow requires the human terminal command. |
| `constant_engrams` | Inspect episodes, diagnostics and local observations. Manage file-bound lessons and portable chips. |
| `constant_dream` | Harvest local lessons or preview rule sections and evaluation candidates. Run trials through the CLI. |
| `constant_record` | Seal an idempotent Dry Master snapshot (`source_sha256`, full redacted tools, subconscious stamp), harvest scars, and sync FTS5 |
| `constant_search` | Search a handle or the latest sealed chapters with SQLite FTS5. Use tools to include calls and outputs. Check match mode and source freshness. |
| `constant_recall` | Read redacted turns and optional paired tool output. Specify a chapter to pin the evidence. |
| `constant_carry` | Materialize a resumable projection in `codex`, `claude`, `opencode`, `antigravity` (`agy`), or a `write_native` plugin (`with_tools`, `render: full\|paged\|triage\|severed`, `until_turn`) |
| `constant_sessions` | Discover local sessions, check coverage and resume partial scans with `next_cursor` |
| `constant_runtimes` | Inspect built-in codecs, configured ACP agents, and discovered `constant-adapter-*` plugins |

## Subconscious Cognitive Kernel

Constant runs a pure-Rust, `<15ms`, `$0`-token autonomic layer beneath Claude Code, Codex CLI, and Antigravity (`agy`) — silent on 90–95%+ of turns and active only when reality diverges:

- **File-bound lessons (`constant engrams`)** track failures, edits and subsequent checks. An incompatible or missing dependency makes a local lesson `dormant`. It can reactivate when all recorded file hashes match. Explicitly withdrawn and legacy `overruled` lessons stay silent. Use `constant engrams list --status dormant --json` to inspect dormant entries.
- **Frenzy Score, Anchor Pulse, Sterile Cockpit, & Severed Innie (`--sever` / `--compare-severed`):** Deterministic telemetry tracks `unanchored_edits` (reset automatically by `cargo test`, `pytest`, `npm test`, `go test`, etc.) and `frenzy_score (0..=100)`. High-frenzy compactions enter **Sterile Cockpit** mode; `constant ask --compare-severed` races the normal mind against a **Severed Innie** (`<target>@severed`) stripped of 100% of prior assistant narrative to break Reasoning Fixation.
- **Executable Vows (`constant vow`):** Lock task-scoped `only_touch`, `forbid`, `max_edits`, and `strict_anchor` contracts enforced live in `<5ms` on `PreToolUse`.
- **Dream (`constant dream`)** harvests local observations without model calls. Rule audits and lesson verification use matched isolated worktrees. Preview costs in target executions with `--dry-run --json`. Check the per-target evidence and `durable_update` before interpreting a recommendation. [Read the experiment design and update policy](tests/EXPERIMENTS.md).
- **Git Cognitive Lockfile (`.constant/chip.json`) & Portable *Pluto* Chips (`constant chip`):** Run `constant chip sync` to commit redacted, SHA-256-signed, `blob_sha256`-anchored scars straight into `.constant/chip.json` (zero raw transcripts in Git). Every teammate who runs `git pull` gets instant `~13ms` `$0` `PreToolUse` whispers across Claude Code, Codex, Antigravity, or T3 Code automatically (tampered chips fail closed); run `constant chip check --strict` in CI (`<50ms`, `$0`) or `--prune` to retire stale scars cleanly inside PR diffs.
- **1-Command Severed Rescue (`constant rescue`):** Auto-detects the freshest active session in `cwd`, strips 100% of prior assistant rationalizations (`RenderMode::Severed` or `--compare-severed`), runs in an ephemeral git worktree behind `--protect-tests` and `--verify-cmd`, and returns an apply-ready verified patch (`--apply` lands immediately).

```bash
constant vow set --only "src/auth.rs" --forbid "migrations/**" --max-edits 8
constant engrams list && constant engrams shepardize
constant chip sync && constant chip check --strict --prune
constant dream --harvest
constant rescue --verify-cmd "cargo test" --apply
```

## Inspect what Constant learned

Use the same handle as `recall`. An episode links a failing check to the
reported edit and recheck through numbered events in the sealed chapter.
A matched sequence is an association. The cause remains open.

```sh
constant engrams episodes cobalt-37 ch04 --json
constant engrams diagnostics attribution --json
constant engrams observations --json
```

Observation is **off by default**. The optional `shadow` policy measures
which reminders would be selected without injecting them. The `audit`
policy records normal hook dispatch and subsequent checks. Neither mode
can tell whether an agent understood a reminder.

[Inspect the evidence contract and reproduce six historical cases](tests/EXPERIMENTS.md#learning-integrity-and-observation).

## Multi-Mind Ask & Tamper-Proof Apply

Race multiple `harness:model` cells (or a Severed Innie via `--compare-severed`) on the exact same frozen Dry Master inside
ephemeral detached git worktrees, catch agents that modify tests to pass,
inspect exact token and prompt-cache usage, and land the winning patch with a
Cognitive Receipt:

```bash
# Race models in isolated worktrees behind SHA-256 test protection
constant ask --to claude:sonnet,codex:gpt-5.4,antigravity \
  --session "$CLAUDE_CODE_SESSION_ID" \
  --with-tools --render triage --isolate worktree \
  --protect-tests --verify-cmd "cargo test" \
  --question "Find the root cause of ECONNRESET and propose a minimal patch." --json

# Browse archived runs, preview, and land the verified winner + Cognitive Receipt
constant runs
constant apply latest --dry-run
constant apply latest --receipt
```

- **Tamper guard (`--protect-tests`, `--protect-paths`, `--restore-protected`):**
  Hashes test files (auto-detected across Rust, JS/TS, Python, Go, Java, Ruby,
  and C#) before target execution and re-verifies hashes before `--verify-cmd`.
  Any edit, deletion, or addition flags `verify.tampered = true`, forces
  `verify.passed = false`, and makes `constant apply` refuse that patch unless
  `--force` is passed.
- **Persistent run archive (`~/.constant/runs/<run-id>/`):** Atomically stores
  raw untruncated `git diff --binary HEAD` patches (with SHA-256 verification),
  redacted `run.json`, and PR-ready Markdown `receipt.md`.
- **Exact `TokenUsage`:** Extracted directly from Claude JSONL (deduped by
  `message.id`), Codex JSONL `token_count`, OpenCode JSON, Antigravity
  `stream-json`, ACP, and plugins — reporting `input_tokens`, `output_tokens`,
  `cache_read_tokens`, `cache_creation_tokens`, `reasoning_tokens`, and
  `cache_hit_pct`.

Isolation modes (`--isolate`):

| Mode | Behavior |
|---|---|
| `auto` *(default)* | `worktree` for multi-target runs inside a git repo; `none` for single target |
| `worktree` | Creates one RAII-guarded detached `git worktree` per target, mirrors uncommitted tracked changes into a temporary baseline commit, captures net edits (including new files), and deletes every worktree unconditionally on drop |
| `readonly` | Passes verified read-only flags (`codex exec -s read-only`, `claude --permission-mode plan`, `agy --mode plan --sandbox`, plugin `readonly: true`; ACP auto-cancels permission prompts) |
| `none` | Runs directly in the conversation's working directory |

## 1-Command Relay & Compiler Triage v2

Hit a usage cap mid-refactor or watch a long thread bloat toward compaction?

```bash
# Auto-detect freshest cwd session -> triage v2 -> attach live dirty git status -> hand off
constant relay codex
constant relay codex --exec      # jump directly into `codex resume <id>`

# Rewind cleanly before a bad turn and fork fresh without thinning the Dry Master
constant rewind cobalt-37 --turn 6 --to claude --render triage --with-tools

# Explicit native carry
constant carry --from codex --to claude --with-tools --render triage
```

`--render triage` (v2) applies deterministic zero-LLM compiler passes over the
Dry Master:

1. Pins Turn 1 and user constraint/decision turns verbatim (`receipt.pinned`).
2. Eliminates superseded duplicate file reads (Kildall dead-store pass, keeping
   the newest read live; `receipt.superseded_reads`).
3. Folds earlier failing tool runs once a later passing run of the same command
   or action succeeds (`receipt.resolved_errors`), while keeping every live
   unresolved failure 100% verbatim.
4. Collapses bulky passing logs (`> 400` chars) into exact `constant recall`
   pointers (`receipt.triaged_tools`) and strips synthetic `[constant: ...]`
   blocks cleanly on re-carry.

Run `constant audit cobalt-37` to preview exact `full` vs `paged` vs `triage`
v2 character savings on any archived session.

## Find a conversation across directories

`constant search --all` checks the latest sealed chapters. Add `--tools` to
include calls and outputs. If the original conversation was never recorded,
use `sessions --contains` to check the native files, including tool output.
This returns matching session metadata. Record a match to verify who said what.

```sh
constant sessions --all --from codex --contains '"referee simulator"' --coverage --json
# Use the previous page's next_cursor with the same filters, even after zero hits.
constant sessions --all --from codex --contains '"referee simulator"' --coverage --json --cursor "$cursor"
```

Codex discovery streams both `.jsonl` and `.jsonl.zst` in place. It leaves the
originals untouched and hashes the source bytes as stored. Add
`--include-archived` to scan the separate `archived_sessions` directory.
An exact ID lookup also checks that directory. If two files share an ID,
discovery shows both with `duplicate_id`. Use the matching path with
`constant record --session` to select that copy.

On MCP, call `constant_sessions(from="codex", all=true, contains='"referee simulator"')`.
Pass the returned `next_cursor` as `cursor` until it is null. CLI scripts that
expect an array can keep using `--json` alone. Use `--coverage --json` for
the same page structure as MCP.

- Check `coverage.inspection` to distinguish a metadata listing from a body scan.
  The inventory counts Codex formats before directory filtering. `eligible`
  counts matching candidates across the selected runtimes.
- `examined_total`, `remaining` and `stop_reason` explain partial results.
  Body scans default to 150 files per page and yield between files after
  eight seconds on MCP or twelve on the CLI. Adjust with `scan_limit` and
  `budget_ms` or `--scan-limit` and `--budget-ms`.
- If `coverage.complete` stays false after the last page, check the inventory
  for unreadable headers, unsupported formats, missing directory information
  and traversal errors. Check `read_errors_total` for failed body reads.
  Restart if `inventory_changed` reports a change in membership or a file
  crossing the cursor. Coverage describes which files were checked. Live
  file contents can still change. Recording performs the full conversation parse.

## The Dry Master & SQLite FTS5 Memory

Every `record`, `relay`, `carry`, `rewind`, and `ask` seals a **Dry Master**
volume at `~/.constant/snapshots/<conversation>/chNN-from-<runtime>.json`
(atomic temp + `fsync` + rename, owner-only `0o700` vault) under schema
`constant/v2`. Constant also maintains a rebuildable derived SQLite FTS5 view
at `~/.constant/index.sqlite` (using bundled `rusqlite`, zero external daemons
or embeddings):

```bash
# Seal a Dry Master without touching any target store (idempotent by sha256)
constant record --session "$CLAUDE_CODE_SESSION_ID" --json

# BM25 search across the latest sealed chapters
constant search --all "ECONNRESET" --tools --json

# Search inside a single handle and pull exact turns + redacted tools verbatim
constant search cobalt-37 "norway yaml" --tools --json
constant recall cobalt-37 ch04 3-9 --tools --json

# Rebuild & WAL-checkpoint the derived FTS5 index
constant index --rebuild --json

# List, audit, restore, or move records across machines
constant snapshots --all --full
constant audit cobalt-37
constant restore <snapshot> --to claude
constant pack cobalt-37 && constant unpack cobalt-37.constant-pack.json

# Atomic retention / compliance expungement (vault + ledger + FTS5; native stores untouched)
constant purge cobalt-37 --dry-run --json
constant purge --match-sha a1b2c3d4 --json
constant purge --older-than 30 --json
```

A single-handle search or recall reads a sealed chapter. CLI JSON and MCP return
`freshness.status`. A matching source hash yields `current`. If it is `changed`,
locate the original session and record its native ID or path to capture the
latest history. `unknown` means the source could not be checked. Explicit
chapter reads return `pinned` and never consult the native source.
`search --all` covers the latest sealed chapter per conversation. No read
silently records a new chapter.

## Blinded Counterfactual Replay

Stop guessing whether `CLAUDE.md`, `AGENTS.md`, `--render triage`, or a new
model actually improves pass rate:

```bash
constant replay \
  --corpus ./eval-corpus/ \
  --targets claude:sonnet,codex:gpt-5.4 \
  --with-tools \
  --compare-renders full,triage \
  --ablate-file CLAUDE.md \
  --isolate worktree \
  --pin-commit \
  --protect-tests \
  --verify-cmd "cargo test" \
  --out replay-report.json
```

- `--ablate-file REL_PATH[,...]` runs paired `baseline` vs `ablated` arms in
  isolated worktrees (removing the tested file before baseline commit without
  ever touching your parent repo) and scores each target **`HELPS`**,
  **`HURTS`**, **`NEUTRAL`** or **`INCONCLUSIVE`** with matched trial receipts.
- `--compare-renders full,triage` crosses render layouts on the exact same Dry
  Masters and reports average projected characters, verify pass/tamper counts,
  and exact token usage per render mode.
- `--pin-commit` checks out each conversation's recorded `subconscious.git_commit`
  before executing. A missing recorded commit fails preflight. To supply a
  known base explicitly, use `--decision-commit SHA`.
- `--trials N` repeats the matched cases. Preview `estimated_runs` with
  `--dry-run --json` and use `--max-runs N` to cap the entire plan.

[Run the offline Burger Experiment](tests/EXPERIMENTS.md) to see how
the same advice can affect two scripted recipients differently.

## Universal Runtimes

Inspect every runtime Constant can drive on this machine:

```bash
constant runtimes --json
```

Constant connects across three tiers:

1. **Built-in native codecs** (zero-config, never hijackable by `PATH`):
   - **Codex CLI** (`read`, `write`, `ask:native`, `usage` — validated `0.167.x`)
   - **Claude Code** (`read`, `write`, `ask:native`, `usage` — validated `2.1.x`)
   - **OpenCode** (`read`, `write`, `ask:native`, `acp`, `usage` — validated `2.x` via `--standalone` and `1.18.x`)
   - **Antigravity (`agy`)** (`read`, `ask:native` via `stream-json` + `--mode plan --sandbox`, `acp`, `usage` — validated `1.5.x`)
   - **Gemini CLI** (`read` only — legacy compat, validated `0.50.x`; never writes `~/.gemini`)
2. **ACP Execution Bus (`~/.constant/runtimes.json` or `$CONSTANT_RUNTIMES`):**
   Drive any Agent Client Protocol (JSON-RPC 2.0 over stdio) agent —
   `opencode acp`, `agy acp`, Zed/JetBrains ecosystem agents, custom harnesses.
   Headless ACP runs auto-cancel `session/request_permission` prompts.
3. **External Plugins (`constant-adapter-<name>`):**
   Drop any executable named `constant-adapter-<slug>` into
   `~/.constant/adapters/` or on `$PATH` implementing the 4-verb JSON stdio
   contract (`manifest`, `read`, `write`, `ask` with optional `usage`). Ships
   with [`examples/constant-adapter-openai-compat.py`](examples/constant-adapter-openai-compat.py)
   for Ollama, vLLM, DeepSeek, OpenRouter, and OpenAI-compatible endpoints.

## Trust Boundary

Constant reads local session files, redacts secrets, seals a Dry Master, indexes
it locally in SQLite FTS5, and writes Constant-owned native projections or feeds
the Dry Master over stdio.

- **What Constant writes under `~/.constant/`:** `trail.jsonl` (`flock`-guarded
  via `.trail.lock`), `engrams.jsonl` (`flock`-guarded via `.engrams.lock`),
  `killed-dreams.jsonl`, `vows/`, `hook-state/`, `policy.json`, `snapshots/`
  (`0o700` Dry Masters), `index.sqlite` (rebuildable FTS5 + engram mirror),
  `runs/<run-id>/` (atomic patches, `run.json`, `receipt.md`), and `cache/`.
- **Native projections (`carry`, `relay`, `restore`, built-in `ask`):**
  - `~/.claude/projects/<cwd-slug>/<id>.jsonl` and `~/.claude/history.jsonl`
  - `~/.codex/sessions/YYYY/MM/DD/rollout-…jsonl`, `~/.codex/session_index.jsonl`,
    and `~/.codex/state_5.sqlite`
  - OpenCode strictly through `opencode [session] import` (never direct SQLite writes)
- **Originals are seeds, never targets.** Source sessions are never overwritten;
  `~/.gemini` is never written.
- **All writes are atomic** (temp sibling + `fsync` + `rename`).
- **Redaction** recursively burns API keys, GitHub/Slack/AWS tokens, PEM private
  keys, JWTs, auth headers, password/token assignments, and emails across prose,
  nested tool payloads, engrams, Cognitive Chips, run archives, and `relay` live
  git summaries — while preserving plain English phrases like `"bearer tokens"`.
  Reasoning traces never cross runtimes.
- **`constant purge`** deletes strictly inside canonicalized
  `~/.constant/snapshots/`, rewrites `trail.jsonl` and `engrams.jsonl` under
  `flock`, prunes `index.sqlite` immediately, and never touches native runtime
  stores.

## Optional Terminal Host & Interactive Explorer

- `constant trail` — 4-level TUI explorer (conversations -> chapters with Dry
  Master metadata -> turns + `Tab` tool toggle + live search -> verbatim viewer;
  `--plain` for scripts).
- `constant sessions` / `constant resume` — interactive session picker and
  re-host launcher (`--plain` / `--json` / `--list` for scripts).
- `constant host [codex|claude|opencode]` — pass-through PTY host with live
  prefix switching (`Ctrl-B c/x/o`, `Ctrl-B t`, `Ctrl-B H`, `Ctrl-B :`, `Ctrl-B d`).

## Rust Library & Development

Constant ships both a binary (`src/main.rs`) and a reusable Rust library crate
(`src/lib.rs`) exposing `constant::alembic`, `constant::adapters`,
`constant::engram`, `constant::dream`, `constant::chip`, `constant::hook`,
`constant::init`, `constant::ask`, `constant::runs`, `constant::index`,
`constant::usage`, `constant::mcp`, `constant::replay`, `constant::purge`,
`constant::trail`, `constant::integration`, and `constant::runtime`.

```bash
cargo test --all                            # 234 tests (lib unit + isolated CLI integration)
cargo clippy --all-targets -- -D warnings   # CI gate (zero warnings)
cargo build --release
```

Low-level Codex/Claude session codecs and base neutral IR are vendored from
[transession](https://github.com/inmzhang/transession) (MIT; see
`src/alembic/LICENSE.transession`).

## License

MIT.
