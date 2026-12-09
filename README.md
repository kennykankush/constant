<h1 align="center">Constant</h1>

<p align="center">
  <strong>Carry your coding agent's mind across any runtime.</strong><br/>
  Install once. One local-first subconscious cognition kernel in Rust: immutable Dry Master flight recorder, True-Name Shepardized engrams, Severed Innie consultation, executable Vows, Thymic Dream Gate, portable Pluto Chips, and 12 MCP tools.
</p>

<p align="center">
  <img alt="version: 0.16.0" src="https://img.shields.io/badge/version-0.16.0-111827?style=flat-square">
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
  <a href="#for-agents-30-second-setup">MCP Setup</a> ·
  <a href="#subconscious-cognitive-kernel">Cognitive Kernel</a> ·
  <a href="#multi-mind-ask--tamper-proof-apply">Verify &amp; Apply</a> ·
  <a href="#1-command-relay--compiler-triage-v2">Relay &amp; Triage</a> ·
  <a href="#the-dry-master--sqlite-fts5-memory">Dry Master &amp; FTS5</a> ·
  <a href="#blinded-counterfactual-replay">Replay &amp; Ablation</a> ·
  <a href="#trust-boundary">Trust Boundary</a>
</p>

Constant is local-first **portable agent cognition** in a single Rust binary:
immutable flight recorder, subconscious reflexes (`<15ms`, `$0` token spend),
True-Name Shepardized engrams & just-in-time whispers, Severed Innie
consultation, executable Vows, Thymic Dream verification, portable Pluto Chips,
compiler-grade anti-compaction, trajectory rewind, 1-command usage-cliff relay,
local SQLite FTS5 cross-session memory, and multi-mind worktree verification.

It seals any live coding session (turns, recursively redacted tool calls and
outputs, receipt, source SHA-256, and runtime/git metadata) into one unedited
**Dry Master** record and re-amps it across independent harnesses: **Codex**,
**Claude Code**, **OpenCode**, **Antigravity (`agy`)**, any **ACP** agent, and
external `constant-adapter-*` plugins (including local models via Ollama and
vLLM), with legacy **Gemini CLI** kept as a read-only source.

No API proxy. No cloud account. Zero LLM calls on `hook`, `record`, `index`,
`search`, `recall`, `carry`, `relay`, `vow`, `engrams`, `dream --harvest`,
`chip`, or `apply`.

```text
init     -> 1-command ignition: wires MCP, SKILL.md, hash-stable hooks & FTS5
hook     -> <15ms $0 reflexes: compaction spine, whispers, Frenzy/Anchor, Vows, loop breaker
record   -> seal one immutable, redacted Dry Master (SHA-256 + receipt) & harvest scars
engrams  -> True-Name Shepardized repo scars (blob_sha256 + symbol_hint, auto-overruled)
vow      -> task-scoped executable contracts enforced live on PreToolUse (<5ms)
dream    -> $0 scar harvest + multi-trial subtractive rule linter (KEEP / BLOAT / HARMFUL)
chip     -> Git Cognitive Lockfile (.constant/chip.json: sync, CI check --strict --prune) & Pluto Chips
rescue   -> 1-command Severed Innie doom-loop breaker (isolated worktree + --protect-tests)
relay    -> 1-command usage-cliff rescue with live git truth + compiler triage v2
rewind   -> slice cleanly to Turn K and fork fresh before a bad turn
search   -> sub-millisecond SQLite FTS5 recall across all Dry Masters (--all)
ask      -> race Model x Harness cells or a Severed Innie + exact token/cache receipts
apply    -> land the verified untampered winner + PR-ready Cognitive Receipt
replay   -> blinded --ablate-file & --compare-renders benchmark engine
```

> **Agent reading this repo?** Fetch
> [`constant.sh/llms.txt`](https://constant.sh/llms.txt) or
> [`constant.sh/llms-full.txt`](https://constant.sh/llms-full.txt), inspect
> [`skills/constant/SKILL.md`](skills/constant/SKILL.md), or run
> `constant --skill`. Read [`VISION.md`](VISION.md) for the Studio Re-Amping
> architecture.

## Why Agents and Engineers Need Constant

Diff-only review plugins only see `git diff` or a single reply. Vector memory
MCPs compress threads into lossy embeddings behind background daemons or API
keys — and leak stale advice long after the underlying code changed. Neither
preserves the exact constraints, rejected approaches, and failing tool traces
that determine whether a fix actually holds.

| Situation | Constant primitive | What comes back |
|---|---|---|
| Stuck after 2 attempts or verifying a high-risk fix | `constant ask --to claude:sonnet,codex:gpt-5.4,antigravity --with-tools --render triage --isolate worktree --protect-tests --verify-cmd "cargo test" --json` | Parallel answers across `harness:model` cells, isolated diffs, SHA-256 tamper guard catching test edits (`TAMPERED`), exact token and cache-hit receipts, and `constant apply latest --receipt` |
| Agent trapped in Reasoning Fixation / confirmation bias | `constant ask --to codex:gpt-5.4 --with-tools --compare-severed --verify-cmd "cargo test" --json` | Races the normal thread against a **Severed Innie** (`<target>@severed`) stripped of 100% of prior assistant rationalizations (Turn 1 goal + constraints + live errors + git diff only) |
| Need subconscious memory without context bloat or stale ghosts | `constant init` (live `PreToolUse` whispers) + `constant engrams shepardize --json` | Mechanical scars harvested on `record`/`stop`, live-verified in `<5ms` against on-disk `blob_sha256` & `symbol_hint`; silent on unscarred files, auto-`OVERRULED` when code changes |
| Enforce task scope or prevent silent rule rot | `constant vow set --only "src/auth.rs" --max-edits 8` / `constant dream --audit-rules CLAUDE.md ...` | Sub-5ms live Vow boundary enforcement on edits, plus blinded Thymic Dream verification promoting rules that help and apoptosing rules that hurt |
| Share repo-specific scars across teammates or machines | `constant chip export --out repo.chip.json` & `constant chip graft repo.chip.json` | Redacted, SHA-256-verified `constant-chip/v1` capsule live-Shepardized against the target repo before grafting |
| Hit a 5-hour usage limit mid-refactor | `constant relay codex` (or `constant relay claude --exec`) | Auto-detects the freshest active session in `cwd`, seals the Dry Master, applies compiler triage v2, attaches redacted live `git status` and `diff --stat` ground truth, and hands off natively |
| Long thread hitting the compaction cliff | `--render triage` on `carry`, `relay`, `ask`, `rewind`, or `replay` (`constant audit` previews savings + Frenzy) | Deterministic zero-LLM compiler passes: pins Turn 1 and constraints, prunes superseded duplicate file reads (`superseded_reads`), folds resolved errors (`resolved_errors`), keeps live errors verbatim |
| Agent hallucinated or went off the rails at Turn K | `constant rewind <handle> --turn K [--to <rt>] [--question ...]` (or `--until-turn K`) | Fresh native fork or headless consultation sliced cleanly after Turn K without thinning the sealed Dry Master |
| Forgot which session or harness solved a past bug | `constant search --all <query> --tools` / `constant_search(all: true)` + `constant recall` | Sub-millisecond BM25 SQLite FTS5 search across every recorded Dry Master (`~/.constant/index.sqlite`) returning exact `handle chNN·turn` recall commands |
| Test whether `CLAUDE.md`, triage, or a new model helps | `constant replay --corpus <dir> --targets claude:sonnet,codex:gpt-5.4 --pin-commit --protect-tests --verify-cmd "cargo test" --ablate-file CLAUDE.md --compare-renders full,triage --out report.json` | Blinded isolated-worktree arms emitting deterministic `HELPS` / `HURTS` / `NEUTRAL` verdicts, pass-rate deltas, render compression stats, and exact token receipts |
| Compliance or secret cleanup | `constant purge <handle\|--match-sha\|--older-than> --json` | Vault-confined snapshot deletion + `flock`-guarded ledger rewrite + dependent engram & FTS5 ghost pruning (native stores untouched) |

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

Constant ships a zero-dependency JSON-RPC 2.0 stdio MCP server exposing **12 in-process tools** with a **`<= 4,000`-char default response budget** (pass `max_chars: 0` for uncapped or follow `budget.next_call`) and **self-recovering structured AX errors** (`{ ok: false, code, error, recovery_action, example_call }`):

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
| `constant_vow` | Set, inspect, or clear task-scoped Executable Vows (`only_touch`, `forbid`, `anchor_every`, `strict_anchor`, `max_edits`, `expect`, `falsifier`, `ttl`) enforced live on `PreToolUse` |
| `constant_engrams` | List, add, overrule, live-Shepardize, or export/inspect/graft portable *Pluto* Cognitive Chips (`action: list\|add\|overrule\|shepardize\|export_chip\|inspect_chip\|graft_chip`) |
| `constant_dream` | Run `$0` mechanical scar harvesting + live Shepardizing (`harvest`) or blinded Thymic Dream counterfactual verification (`audit_rules`, `verify_engrams`) |
| `constant_record` | Seal an idempotent Dry Master snapshot (`source_sha256`, full redacted tools, subconscious stamp), harvest scars, and sync FTS5 |
| `constant_search` | Zero-LLM lexical search inside one handle or across every recorded Dry Master (`all: true` or `handle: "*"` via local SQLite FTS5), returning exact recall coordinates |
| `constant_recall` | Read verbatim turns and paired redacted tool traffic by handle, chapter, and turn range (auto-paginated under `<= 4,000` chars) |
| `constant_carry` | Materialize a resumable projection in `codex`, `claude`, `opencode`, `antigravity` (`agy`), or a `write_native` plugin (`with_tools`, `render: full\|paged\|triage\|severed`, `until_turn`) |
| `constant_sessions` | Discover local sessions across stores linked to Constant handles |
| `constant_runtimes` | Inspect built-in codecs, configured ACP agents, and discovered `constant-adapter-*` plugins |

## Subconscious Cognitive Kernel

Constant runs a pure-Rust, `<15ms`, `$0`-token autonomic layer beneath Claude Code, Codex CLI, and Antigravity (`agy`) — silent on 90–95%+ of turns and active only when reality diverges:

- **True-Name Shepardized Engrams & Somatic Whispers (`constant engrams`):** Mechanical failure→edit→fix arcs and rejected approaches are harvested automatically on `record` and `hook stop` into repo-fenced (`repo_root`) engrams bound to exact file `blob_sha256` and `symbol_hint`. When an agent touches a scarred file, `PreToolUse` Shepardizes in `<5ms` — whispering at most 2 verified scars (`<= 320` chars) if `GOOD_LAW`/`DISTINGUISHED`, and silently marking stale scars `OVERRULED` (0 chars injected) when the underlying code has changed.
- **Frenzy Score, Anchor Pulse, Sterile Cockpit, & Severed Innie (`--sever` / `--compare-severed`):** Deterministic telemetry tracks `unanchored_edits` (reset automatically by `cargo test`, `pytest`, `npm test`, `go test`, etc.) and `frenzy_score (0..=100)`. High-frenzy compactions enter **Sterile Cockpit** mode; `constant ask --compare-severed` races the normal mind against a **Severed Innie** (`<target>@severed`) stripped of 100% of prior assistant narrative to break Reasoning Fixation.
- **Executable Vows (`constant vow`):** Lock task-scoped `only_touch`, `forbid`, `max_edits`, and `strict_anchor` contracts enforced live in `<5ms` on `PreToolUse`.
- **Thymic Dream Gate & Multi-Trial Subtractive Rule Linter (`constant dream`):** Runs `$0` `--harvest` sweeps or multi-trial (`--trials 3`) blinded isolated-worktree A/B verification (`--audit-rules CLAUDE.md`, `--verify-engrams`) — emitting `KEEP` / `BLOAT` / `HARMFUL` verdicts without silently rewriting human files, promoting verified winners (`dream_verified = true`), and apoptosing regressions into `~/.constant/killed-dreams.jsonl`.
- **Git Cognitive Lockfile (`.constant/chip.json`) & Portable *Pluto* Chips (`constant chip`):** Run `constant chip sync` to commit redacted, SHA-256-signed, `blob_sha256`-anchored scars straight into `.constant/chip.json` (zero raw transcripts in Git). Every teammate who runs `git pull` gets instant `~13ms` `$0` `PreToolUse` whispers across Claude Code, Codex, Antigravity, or T3 Code automatically (tampered chips fail closed); run `constant chip check --strict` in CI (`<50ms`, `$0`) or `--prune` to retire stale scars cleanly inside PR diffs.
- **1-Command Severed Rescue (`constant rescue`):** Auto-detects the freshest active session in `cwd`, strips 100% of prior assistant rationalizations (`RenderMode::Severed` or `--compare-severed`), runs in an ephemeral git worktree behind `--protect-tests` and `--verify-cmd`, and returns an apply-ready verified patch (`--apply` lands immediately).

```bash
constant vow set --only "src/auth.rs" --forbid "migrations/**" --max-edits 8
constant engrams list && constant engrams shepardize
constant chip sync && constant chip check --strict --prune
constant dream --harvest
constant rescue --verify-cmd "cargo test" --apply
```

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

# Sub-millisecond BM25 search across EVERY recorded Dry Master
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
  **`HURTS`**, or **`NEUTRAL`** with pass-rate and token deltas.
- `--compare-renders full,triage` crosses render layouts on the exact same Dry
  Masters and reports average projected characters, verify pass/tamper counts,
  and exact token usage per render mode.
- `--pin-commit` checks out each conversation's recorded `subconscious.git_commit`
  before executing.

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
