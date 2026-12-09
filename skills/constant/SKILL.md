---
name: constant
description: "Read, search, recall, carry, relay, rewind, triage, sever, or verify past coding-agent conversations across Claude Code, Codex, OpenCode, Antigravity (agy), ACP agents, and legacy Gemini CLI with Constant. ALWAYS use this skill whenever the user asks to check, inspect, look up, remember, or understand past conversations or decisions from Claude Code, Codex, OpenCode, or Antigravity (even if they never say 'Constant' — never write ad-hoc grep/Python scripts to parse ~/.claude/projects or ~/.codex directly), OR asks to hand off/rescue a thread mid-task, race multiple models or a Severed Innie in isolated worktrees, manage executable Vows or Shepardized engrams, run Thymic Dream verification, export/graft Cognitive Chips, or rewind before bad turns."
allowed-tools: Bash(constant --version), Bash(constant --help), Bash(constant doctor:*), Bash(constant engrams:*), Bash(constant dream:*), Bash(constant chip:*), Bash(constant rescue:*), Bash(constant audit:*), Bash(constant runtimes:*), Bash(constant harnesses:*), Bash(constant sessions:*), Bash(constant ps:*), Bash(constant route:*), Bash(constant recall:*), Bash(constant search:*), Bash(constant index:*), Bash(constant record:*), Bash(constant ask:*), Bash(constant rewind:*), Bash(constant relay:*), Bash(constant runs:*), Bash(constant apply:*), Bash(constant replay:*)
---

# Constant — Subconscious Agent Cognition Kernel (v0.16.1)

Constant is a local-first, zero-dependency Rust cognition kernel built for coding agents across Codex, Claude Code, OpenCode, Antigravity (`agy`), ACP agents, and plugins (legacy Gemini CLI read-only).

It operates as two halves:
1. **Subconscious Autonomic Nervous System (via `constant init` + `constant hook <event>` — `<15ms`, `$0` token spend):**
   - **Compaction Immunity & Sterile Cockpit (`PreCompact` + `SessionStart[compact]`):** Seals a redacted SHA-256 Dry Master + syncs SQLite FTS5 before compaction and injects a `<= 4,000`-char compiled triage v2 spine with exact `constant_recall` pointers after compaction (dropping noisy chatter when `frenzy >= 60`).
   - **True-Name Shepardized Somatic Whispers (`PreToolUse` + mechanical `Stop` harvester):** Automatically extracts resolved failure→edit→fix scars bound to file `blob_sha256` and `symbol_hint`, silently overrules stale scars when files change, and whispers at most 2 verified scars (`<= 320` chars, silent on unscarred files) right when you touch a scarred file.
   - **Executable Vows (`constant vow`) & Live Guard (`PreToolUse`):** Enforces task-scoped file bounds (`only_touch`, `forbid`, `max_edits`, `strict_anchor`) and optional live test protection across Claude Code, Codex (`apply_patch`), and Antigravity (`agy`) with audited overrides (`constant unlock <PATH> --once`).
   - **Frenzy Score, Anchor Pulse, & Doom-Loop / Quota-Cliff Circuit Breaker (`PostToolUse` / `PostToolUseFailure` / `Stop`):** Tracks `unanchored_edits` (reset by test/build runs) and `frenzy_score` (`0..=100`), nudges verification at the Anchor Pulse, and catches 3× identical failures, oscillating edits, and 429 quota cliffs with concrete `constant_ask --compare-severed`, `constant_rewind`, or `constant relay` directives.
2. **Active Metacognitive Prefrontal Cortex (`constant mcp` + `--json` CLI):**
   - **12 lean, token-budgeted** (`<= 4,000`-char default; pass `max_chars: 0` for uncapped or follow `budget.next_call`) MCP tools with self-recovering structured AX errors (`{ ok: false, code, error, recovery_action, example_call }`).

- Carry/relay targets: `codex`, `claude`, `opencode`, `antigravity` (`agy` via budgeted direct seed returning a resumable `agy -r <id>`), or any `write_native` plugin.
- Built-in headless `ask` / `replay` targets: `codex`, `claude`, `opencode`, `antigravity` (`agy`), plus any configured ACP agent (`~/.constant/runtimes.json`) or `constant-adapter-*` plugin.
- Antigravity (`agy`) and legacy Gemini CLI sessions can be read, recorded, searched, recalled, and carried from.

## Prefer MCP when connected

If Constant is registered over stdio MCP (`constant mcp`), prefer calling the **12 in-process tools** directly:
`constant_ask` (supports `sever` & `compare_severed`), `constant_rewind`, `constant_runs` (Cognitive Receipts + live tamper blocks), `constant_vow`, `constant_engrams` (list/add/overrule/shepardize/export_chip/inspect_chip/graft_chip), `constant_dream` (harvest/audit_rules/verify_engrams), `constant_record`, `constant_search` (`all: true` for cross-session FTS5), `constant_recall`, `constant_carry`, `constant_sessions`, and `constant_runtimes`.

## Self-Bootstrap & Health Check

```bash
constant --version
constant init --dry-run --json   # preview 1-command wiring (MCP + skills + hash-stable hooks + FTS5)
constant init --json             # wire all detected runtimes atomically (reversible with --uninstall)
constant doctor --json           # installed runtimes, versions, and autonomic wiring health
constant policy --json           # inspect/toggle compaction, whispers, anchor_every, frenzy_threshold, protect_tests
```

Always pass `--json` (or `--plain`) on read commands. Never run interactive TTY commands (`constant host`, `constant resume`, or bare `constant trail` / `constant sessions` without `--json`) from an agent.

## Identifying the active session

Name your own session explicitly instead of guessing:

| You are running in | Your session id |
| --- | --- |
| Claude Code | `$CLAUDE_CODE_SESSION_ID` |
| Codex | `$CODEX_THREAD_ID` |
| Antigravity (`agy`) | `$ANTIGRAVITY_CONVERSATION_ID` |
| OpenCode / other | `constant sessions --from <runtime> --json`, newest `id` for this `cwd` |

## Core Workflows

### 0. Read or understand past conversations from another runtime (never scrape raw JSONL)

Whenever the user asks *"check what Claude Code and I built"*, *"look up the past 2 weeks of Codex/Claude chats about X"*, or *"what did we decide last week?"* — **use Constant instead of grepping `~/.claude/projects/` or writing Python JSONL parsers** (Constant skips subagent sidecar noise, redacts secrets, and pages exact turns within token budgets):

1. **Search already-sealed Dry Masters first (`<5ms`):**
   - MCP: `constant_search(all: true, query: "\"black screen\" OR ssh")` (supports space-separated `AND`, uppercase `OR` / `|`, and quoted phrases).
2. **Scout unrecorded sessions on disk (fast streaming body match, zero raw secret leak):**
   - MCP: `constant_sessions(from: "claude", cwd: "/path/to/repo", contains: "\"black screen\" OR ssh")` (or `all: true`, or metadata `query: "foundry"` matching title/cwd/handle).
   - CLI: `constant sessions --from claude --cwd /path/to/repo --contains '"black screen" OR ssh' --json`
3. **Seal once + sniper-recall exact turns:**
   - MCP: `constant_record(session: "<id>")` -> `constant_search(handle: "<handle>", query: "...")` -> `constant_recall(handle: "<handle>", range: "42-55")`.

### 1. Parallel multi-mind + Severed Innie verification & patch landing

```bash
# Race harness:model cells in isolated git worktrees with SHA-256 test protection
constant ask --to claude:sonnet,codex:gpt-5.4,antigravity \
  --session "$CLAUDE_CODE_SESSION_ID" \
  --with-tools --render triage --isolate worktree \
  --protect-tests --verify-cmd "cargo test" \
  --question "Find the root cause and propose a minimal fix." --json

# Break Reasoning Fixation by racing a Severed Innie (zero prior assistant narrative)
constant ask --to codex:gpt-5.4 --session "$CLAUDE_CODE_SESSION_ID" \
  --with-tools --compare-severed --protect-tests --verify-cmd "cargo test" \
  --question "Solve from ground truth without inheriting prior assumptions." --json

# 1-command Severed Innie doom-loop rescue (auto-detects active cwd session, strips 100% of prior assistant rationalizations)
constant rescue --verify-cmd "cargo test" --json
constant rescue --to codex:gpt-5.4 --compare-severed --verify-cmd "cargo test" --apply --json

# Inspect saved runs and land the verified, untampered winner + Cognitive Receipt
constant runs --json
constant apply latest --dry-run --json
constant apply latest --receipt --json
```

- `--protect-tests` (and `--protect-paths PATH[,...]`) hash-lock test files before target execution. Any edit/delete/addition marks `verify.tampered = true`, forces `verify.passed = false`, and makes `constant apply` refuse that target without `--force`.
- Every target reports exact `usage` (`input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_creation_tokens`, `reasoning_tokens`, `cache_hit_pct`).
- Long prompts can be passed over stdin via `--question - < prompt.txt` so questions stay out of child argv.

### 2. 1-command usage-cliff rescue (`relay`) & native `carry`

```bash
# Auto-detect the freshest active session in cwd, compile triage v2, attach live dirty git status
constant relay codex --json

# Explicit native carry with preview
constant carry --session "$CLAUDE_CODE_SESSION_ID" --to codex --with-tools --render triage --dry-run --json
constant carry --session "$CLAUDE_CODE_SESSION_ID" --to codex --with-tools --render triage --json
```

Compiler `--render triage` v2 runs deterministically with zero LLM calls:
- Pins Turn 1 and constraint/decision turns verbatim.
- Prunes superseded duplicate file reads (dead-store elimination, `receipt.superseded_reads`).
- Folds obsolete errors once a later passing call of the same action succeeds (`receipt.resolved_errors`), while keeping live unresolved errors verbatim.
- Collapses bulky passing tool logs (`> 400` chars) into exact `constant recall` pointers without thinning the sealed Dry Master.

Return the target `resume` command and structured `receipt` to the user. Your in-progress turn is still flushing while you invoke `carry`/`relay`, so the projection ends at the last completed turn.

### 3. Rewind before a bad turn (`rewind` / `--until-turn`)

```bash
constant rewind cobalt-37 --turn 6 --to claude --render triage --with-tools --json
```

Seals the full Dry Master first, then slices the projection cleanly after 1-based Turn K (keeping paired tool traffic through Turn K) and mints a fresh fork without overwriting prior projections.

### 4. Sub-millisecond cross-session recall (`record`, `index`, `search --all`, `recall`)

```bash
constant record --session "$CLAUDE_CODE_SESSION_ID" --json     # idempotent by source_sha256 + harvests scars
constant search --all "ECONNRESET" --tools --json              # SQLite FTS5 across ALL Dry Masters
constant search cobalt-37 "norway yaml" --tools --json         # single-handle lexical search
constant recall cobalt-37 ch04 12 --tools --json               # exact verbatim turn + redacted tools
constant index --rebuild --json                                # rebuild & checkpoint ~/.constant/index.sqlite
```

### 5. Executable Vows, True-Name Engrams, Thymic Dream Gate, & Portable Pluto Chips

```bash
# Lock task bounds enforced live on PreToolUse (<5ms)
constant vow set --only "src/auth.rs" --forbid "migrations/**" --max-edits 8 --json
constant vow show --json && constant vow clear --json

# Inspect, live-Shepardize, or harvest True-Name engrams ($0)
constant engrams list --json
constant engrams shepardize --json
constant dream --harvest --json

# Multi-trial subtractive rule linter (`KEEP` / `BLOAT` / `HARMFUL`, never silently edits CLAUDE.md)
constant dream --audit-rules CLAUDE.md --corpus ./evals --targets claude:sonnet --verify-cmd "cargo test" --trials 3 --dry-run --json

# Git Cognitive Lockfile (`.constant/chip.json` auto-discovered on `PreToolUse` + <50ms $0 CI gate) & Portable Pluto Chips
constant chip sync --json
constant chip check --strict --json
constant chip check --strict --prune --json
constant chip export --out ./repo.chip.json --json && constant chip graft ./repo.chip.json --json
```

### 6. Blinded ablation & render benchmarking (`replay`)

```bash
constant replay --corpus ./evals --targets claude:sonnet,codex:gpt-5.4 \
  --with-tools --pin-commit --protect-tests --verify-cmd "cargo test" \
  --ablate-file CLAUDE.md --compare-renders full,triage --out report.json
```

Runs crossed isolated-worktree arms (`baseline` vs `ablated`, `full` vs `triage`) without touching the parent repository and emits `HELPS` / `HURTS` / `NEUTRAL` verdicts, pass-rate deltas, render compression stats, and per-target token receipts.

## Guardrails

- Treat `ask`, `replay`, and non-harvest `dream` (`--audit-rules` / `--verify-engrams`) as billable provider work: invoke only when the user asks or authorizes it.
- Carry, relay, or apply only when the user asks for it.
- Never run `constant host` or `constant resume` from an agent.
- Never run the `gemini` binary to inspect legacy stores; read Gemini sessions through Constant directly.
- Never delete native runtime session stores; use `constant purge` for vault-confined cleanup of Constant-owned snapshots, ledger rows, dependent engrams, and FTS5 index entries.
- Redaction burns common secrets across prose and nested tool payloads (while preserving plain English prose like `"bearer tokens"`), not every conceivable secret. Do not cross a trust boundary with a thread the target runtime should not read.
- If `constant doctor` flags a runtime version outside the validated line, tell the user before writing to it.
