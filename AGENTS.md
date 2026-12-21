# Constant Agent Instructions

Constant is local-first cognitive continuity infrastructure for coding agents:
one unedited, redacted **Dry Master** conversation record, re-amped across
Codex, Claude Code, OpenCode, Antigravity (`agy`), ACP agents, and external
`constant-adapter-*` plugins (with legacy Gemini CLI kept as a read-only source).

Read [`VISION.md`](VISION.md) before making architectural or product decisions.
Default posture: preserve the product spine before building. Do not turn this
into a generic multi-agent dashboard, model router, API proxy, or lossy summary
database.

## Core Frame

```text
read one runtime's local session        (alembic loader -> neutral IR)
distill & redact into the Dry Master    (messages + redacted tools + receipt + sha256 + subconscious)
seal the record                         (~/.constant/snapshots — the durable Dry Master)
project or re-amp across runtimes       (carry | parallel ask | counterfactual replay | mcp)
govern & search deterministically       (record | search | recall | pack/unpack | purge)
```

The claim is not native shared memory. The claim is **portable, unedited
conversation continuity and multi-runtime differential replay** — the Dry Master
record is the durable artifact; native sessions are disposable, reprintable
projections of it.

## Invariants (do not regress)

1. **Originals are seeds, never targets.** A carry, ask, or replay never
   overwrites the user's source session; Constant manages its own projections
   and fresh consultation forks.
2. **All materializations and ledger rewrites are atomic** (temp sibling +
   fsync + rename), and ledger writes (`~/.constant/trail.jsonl`) hold an
   exclusive advisory `flock` (`~/.constant/.trail.lock`). A failed or
   interrupted write must leave previous state intact.
3. **Identity is declared before it is detected.** Resumed ids are tracked;
   fresh Claude children get a minted `--session-id`; filesystem detection is
   the fenced (cwd + spawn-time) fallback, not the primary.
4. **Redaction applies to every carried and recorded string**, including nested
   tool arguments and tool outputs. Reasoning traces never cross runtimes.
5. **Lossiness is declared** — every carry, record, and ask reports a structured
   receipt (`turns`, `tools`, `dropped_tools`, `dropped_reasoning`,
   `dropped_scaffold`, `redactions`). No silent drops.
6. **Required registry steps are real errors.** Codex's sqlite row and
   OpenCode's `opencode [session] import` must succeed or fail loudly — never a
   session that resume cannot find. Never write OpenCode's sqlite directly.
7. **The Dry Master is strictly richer than any projection.** Snapshots store
   full redacted messages plus tool calls/outputs (up to `RECORD_TOOL_OUTPUT_CAP`),
   persisted `CarryReceipt`, `source_sha256`, and subconscious metadata under
   `metadata.extra["constant"]` (`schema: "constant/v2"`). Chat-only or paged
   projections derive downward via `project_from_dry()` without thinning the
   sealed snapshot.
8. **Multi-mind runs are isolated and non-destructive.** Parallel `ask` and
   `replay` never let two runtimes race on the live working tree. `--isolate
   worktree` creates RAII-guarded ephemeral detached git worktrees (cleaned up
   unconditionally on `Drop`), captures net diffs, and never pollutes normal
   `carry` pair-reuse (`consult-worktree` rows are excluded from reuse lookup).
9. **Vault containment for `purge`.** `constant purge` only deletes files whose
   canonicalized path is verified inside `~/.constant/snapshots/` and never
   touches native runtime stores.
10. **Optional terminal host remains clean and non-destructive.** `constant host`
    is demoted behind the agent-first surfaces (`ask`, `mcp`, `record`, `search`,
    `recall`, `replay`, `carry`) but kept working as a pass-through PTY proxy
    that never dies mid-gesture.

## Architecture Map

- `src/lib.rs` — reusable Rust library crate + CLI dispatcher (`src/main.rs` is
  a thin binary entrypoint; includes `relay`, `rescue`, `apply`, `runs`, `index`,
  `search --all`, `audit` triage + Frenzy preview, `vow`, `engrams`, `dream`,
  `chip`).
- `src/alembic/discovery.rs` and `src/alembic/formats/rollout.rs` — shared CLI/MCP
  pagination, coverage and in-place JSONL/Zstandard reads. Check native history
  with `contains`. Follow `next_cursor` even after an empty page. A metadata
  inventory alone cannot establish that a conversation never happened.
- `src/alembic/` — loaders, `distill_dry`, `project_from_dry`, redaction,
  receipts, paged + compiler-grade `triage` v2 + `severed` Innie renderers
  (dead-store read pruning + resolved-error folding + live git ground truth +
  `session_frenzy_metrics`), lexical search, SHA-256, native format codecs
  (`claude`, `codex`, `opencode`, `antigravity`, read-only `gemini`).
- `src/adapters/` — 3-tier universal runtime registry (`AdapterRegistry`):
  built-in native codecs (never hijackable by PATH plugins), ACP JSON-RPC 2.0
  stdio bus (`acp.rs`, auto-cancels permission prompts), and external
  `constant-adapter-<name>` 4-verb JSON/stdio plugin protocol (`plugin.rs`).
- `src/brain/` — Portable Brain subsystem (`constant brain`): read-only substrate
  scanner (`scan.rs`), Git-identity repo bindings (`bindings.rs`), PQ-`age`
  encrypted `.cbrain` archive/pack/unpack (`archive.rs`, `pack.rs`, `unpack.rs`,
  `wiring.rs`), cross-runtime instruction sync (`sync.rs`), causal `.crules`
  governance (`rules.rs`), read-only shadow selection (`select.rs`), and
  default-off opt-in offline delivery (`deliver.rs`).
- `src/usage.rs` — exact per-`<harness>:<model>` `TokenUsage` extractors across
  Claude JSONL, Codex JSONL, OpenCode JSON, Antigravity `stream-json`, ACP, and
  plugins.
- `src/runs.rs` — `ProtectConfig` (`--protect-tests`, `--protect-paths`,
  `--restore-protected`), SHA-256 tamper verification, persistent run archive
  (`~/.constant/runs/<run-id>/`), `constant apply`, `constant runs`, and
  PR-ready Cognitive Receipt renderer.
- `src/index.rs` — derived local SQLite FTS5 + engram materialized view
  (`~/.constant/index.sqlite`, `schema: constant-fts5/v2`), incremental sync,
  `--rebuild` WAL checkpoint, BM25 `search --all`, and ghost pruning on `purge`.
- `src/engram.rs` — True-Name Shepardized Engrams (`~/.constant/engrams.jsonl`,
  `flock`-guarded), zero-LLM mechanical scar harvester (invoked automatically on
  `record` and `hook stop`), sub-5ms `shepardize_for_path` live verification
  (`GOOD_LAW` / `DISTINGUISHED` / `DORMANT` / `OVERRULED`), silence-by-default whisper
  budgeting, and vault-purge pruning.
- `src/dream.rs` — Thymic Dream Gate & Multi-Trial Subtractive Rule Linter
  (`constant dream --harvest`, `--audit-rules --trials N`, `--verify-engrams`):
  blinded isolated-worktree counterfactual verification emitting non-destructive
  `KEEP`/`BLOAT`/`HARMFUL` rule verdicts, promoting verified lift
  (`dream_verified = true`), and apoptosing regressions into
  `~/.constant/killed-dreams.jsonl`.
- `src/chip.rs` — Git Cognitive Lockfile (`.constant/chip.json` via `constant
  chip sync|check`, auto-discovered fail-closed on `PreToolUse`) & Portable
  *Pluto* Cognitive Chips (`export|inspect|diff|graft`, `schema: constant-chip/v1`).
- `src/ask.rs` — in-process single & parallel multi-mind `"burger"` engine
  (including `--sever` and `--compare-severed` `<target>@severed` arms), RAII
  `EphemeralWorktree` isolation (with `--ablate-file` support), verified
  `--isolate readonly` flags, tamper-guarded `--verify-cmd`, and deterministic
  zero-LLM `DivergenceReport`.
- `src/hook.rs` — stateless autonomic hook engine (`constant hook <event>`,
  `constant policy`, `constant unlock`, `constant vow`) speaking native Claude
  Code, Codex CLI (`apply_patch`), and Antigravity (`agy` camelCase) hook
  protocols: compaction immunity + Sterile Cockpit mode (`PreCompact` +
  `SessionStart[compact]`), live `PreToolUse` Executable Vows + Shepardized
  somatic whispers + optional test-integrity guard, monotonic Frenzy Score /
  Anchor Pulse / doom-loop & quota-cliff circuit breaker, and
  `CONSTANT_HOOK_DEPTH` recursion guard.
- `src/init.rs` — one-command atomic, idempotent, reversible ignition
  (`constant init`, `constant doctor` wiring audit) across Claude Code, Codex
  (line-preserving `config.toml` + hash-stable `hooks.json`), Antigravity, and
  OpenCode.
- `src/mcp.rs` — zero-dependency JSON-RPC 2.0 stdio MCP server (`constant mcp`)
  serving the embedded agent guide at `constant://skill.md` and 12 token-budgeted (`<= 4,000`-char default with `budget.next_call`
  cursors) in-process tools (`constant_runtimes`, `constant_sessions`,
  `constant_record`, `constant_search` with `all: true` FTS5, `constant_recall`,
  `constant_carry`, `constant_rewind`, `constant_ask` with `sever` /
  `compare_severed` / `protect_tests`, `constant_runs`, `constant_vow`,
  `constant_engrams`, `constant_dream`) and self-recovering AX error contracts.
- `src/replay.rs` — counterfactual differential replay & blinded ablation engine
  (`constant replay`) with Turn K / `auto` truncation, `--pin-commit`,
  `--ablate-file`, `--compare-renders`, and `--protect-tests`.
- `src/purge.rs` — atomic snapshot, ledger, engram, & FTS5 expungement
  (`constant purge`).
- `src/trail.rs` — `flock`-guarded lineage ledger, deterministic handle minting,
  and fork-DAG reconstruction.
- `src/explorer.rs` / `src/picker.rs` / `src/host.rs` — optional interactive
  terminal TUIs and PTY host.

## Before Editing

1. Read `VISION.md`, `README.md` (current behavior), and `CHANGELOG.md`.
2. If touching a codec, inspect the runtime's REAL local session format first —
   formats are undocumented and drift between releases; round-trip tests are the
   early warning.
3. Treat `~/.claude`, `~/.codex`, `~/.gemini`, the OpenCode store, auth files,
   history files, and logs as sensitive. Never display raw tokens.
4. **Never run `gemini` in a directory whose store holds legacy-format chats**
   — its migration has deleted them. `gemini --version` only.
5. OpenCode is written ONLY through `opencode [session] import`; never write its
   sqlite directly.

## Testing

```bash
cargo test --all                            # lib unit + CLI integration tests (isolated stores)
cargo clippy --all-targets -- -D warnings   # CI gate (zero warnings)
```

Integration tests isolate every store via env (`HOME`, `CODEX_HOME`,
`CLAUDE_CONFIG_DIR`, `XDG_DATA_HOME`) — they must never touch real session
stores. Tests that need a real runtime binary (e.g., `opencode session import`)
skip when it is absent.

## Language

Use "runtime" or "agent CLI" in user-facing language.

Consistent terms:

- **Constant**
- **Dry Master** (the full redacted record volume under `~/.constant/snapshots`)
- **carry** (public verb for native projection materialization; "distillation" is internal)
- **ask** (single or parallel multi-mind consultation on the frozen Dry Master)
- **replay** (counterfactual differential replay across archived Dry Masters)
- **alembic** (loaders, sanitize/redact, native codecs)
- **projection** (a Constant-owned native session)
- **trail** (the lineage ledger), **receipt** (kept/dropped/redacted accounting)
- **source runtime / target runtime**
