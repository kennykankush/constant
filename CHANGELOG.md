# Changelog

All notable changes to Constant are recorded here. This project adheres to
[Semantic Versioning](https://semver.org/).

## [0.17.1] - 2026-12-22 - Fast FTS5 Stat Cache, Compaction Correction Priority, Scar Fix Summaries & Hook Precision

### Fixed

- **Fast FTS5 search & `PreCompact` indexing (`src/index.rs`):** Upgraded the derived SQLite FTS5 cache to `constant-fts5/v4` with a two-tier Unix stat + 50 ms racy-`ctime` observation cache (`vault_stat_stamp` + `volume_obs_cache`). Eliminates full-vault snapshot re-reading and SHA-256 re-hashing on unchanged vaults (`1,309 ms` -> `136 ms` on 187 MiB miss queries, `9.3 ms` on matching hits, `62 ms` on incremental `+1` snapshot syncs) while preserving single-FD SHA-256 verification on new, replaced, racy, or same-length/same-`mtime` overwritten snapshots and fail-closed tombstone checks.
- **Compaction spine correction priority (`src/alembic/render.rs`, `src/hook.rs`):** Expanded `is_constraint_turn` with ordinary user correction cues (`instead`, `switch to `, `actually `, `now use `, `no longer `, `stop using `, `scratch that`, `from now on`, etc.), retained the **latest 6** constraint/correction turns in `compile_compaction_spine` (instead of dropping later corrections after the first 6), included final-2-turn corrections under Sterile Cockpit, and added an explicit later-turn precedence hint.
- **Scar capture & fix summaries (`src/experience/check.rs`, `src/experience/episode.rs`, `src/engram.rs`):** Captured ordinary fail-then-fix loops where errors cite only the test file (or no path) and a single unambiguous implementation file is edited, added support for trailing `2>&1`, nested Codex `metadata.exit_code`, echoed code snippets inside Claude `Edit` results, Go `ok  ` / `--- PASS:`, non-test checkers (`mypy`/`ruff`/`tsc`/`eslint`/`pyright`), and `write_to_file`/`create_file`/`MultiEdit` paths while preserving all strict negative controls. Extracted redacted `'old' -> 'new'` fix diffs into harvested `Scar` summaries and `PreToolUse` whispers.
- **Quota-cliff false positives (`src/hook.rs`):** Suppressed `[constant:quota-cliff]` on verifier/test-runner commands and local test/compiler diagnostics (such as failing `test_rate_limit_window`), and enforced identifier boundaries around quota phrases.
- **Out-of-repo shell write drift (`src/hook.rs`):** Restricted `PostToolUse` `unanchored_edits` and Vow edit counting strictly to in-repo relative paths so scratch writes outside the repo (e.g. `/tmp/...`) do not inflate drift while `PreToolUse` self-disarm and Vow confinement remain active.

### Documentation

- Rewrote `README.md` for both human developers and coding agents (`v0.17.0` portability, agent-first operating contract, honest defaults).

## [0.17.0] - 2026-12-22 - Portable Brain: Encrypted Transfers, Cross-Runtime Sync & Scoped Rule Governance

### Move sessions and setup across machines (`constant brain`)

- **Read-only substrate scanning (`constant brain scan`, `constant doctor --substrate`):** Inventories global instructions, Claude/Codex project memories, skills, runtime configs, secret fields (counts only, never raw values), and Constant vault integrity with explicit `coverage.complete` and error counters.
- **Post-quantum encrypted `.cbrain` archives (`constant brain keygen`, `pack`, `unpack`, `calibrate`):** Transfers sealed Dry Masters, global instructions, project memories, and gated Tier-2 wiring between machines (including macOS to Linux) without mutating source files. Supports `--dry-run` preview, Git-identity repo calibration (`constant-repo/v1`) across renamed checkouts, incremental `--base` delta receipts, 3-way conflict parking that preserves local edits, purge tombstone anti-resurrection, crash-safe transactional recovery, and explicit Tier-2 approval (`--apply-wiring --approve-plan`).
- **Cross-runtime instruction sync (`constant brain sync`):** Projects canonical instructions across Claude Code, Codex, OpenCode, and Antigravity while preserving headings, conditions, and exceptions, flagging unresolved overlapping-scope conflicts instead of silently flattening rules, and supporting byte-exact managed removal.
- **Causal rules bundles and governed selection (`constant brain rules`, `select`, `deliver`):** Exports and imports separate encrypted `.crules` bundles (`export`, `import`, `approve`, `withdraw`, `pair`, `status`) that strip raw local source pins on export, keep new grants pending local approval/rebind, suspend concurrent revision forks, and union withdrawals monotonically without resurrecting revoked rules on stale replay. `constant brain select --shadow` evaluates applicability read-only; `constant brain deliver --opt-in --sink offline` is opt-in, offline-only, and revalidates live authority, pins, and native coverage before atomic claim commit. Automatic live hook delivery remains off by default.

### Fixed

- Resolved Rust `1.100.1` `clippy --all-targets -- -D warnings` diagnostics across `src/brain/`, `src/alembic/compensation.rs`, and `src/trail.rs` while preserving early-reject digest matching.

## [0.16.3] - 2026-12-14 - Compressed Codex history and resumable discovery

### Find and verify history

- The local MCP server now serves the bundled guide at `constant://skill.md`. Its startup instructions and all 12 tools describe when to use sealed chapters, native discovery and evidence checks.
- Codex discovery, exact ID lookup, recording and native body search now stream `.jsonl.zst` alongside `.jsonl`. Use `--include-archived` or MCP `include_archived` to browse the separate archive. Duplicate IDs retain both file paths.
- `constant_sessions` and `constant sessions --coverage --json` report formats, unreadable sources, scan progress and a continuation cursor. Continue even after an empty page. A changed inventory or failed read keeps coverage incomplete.
- Empty searches of sealed chapters now explain how to check tool outputs and unrecorded sessions.

### Evaluate lessons and agent runs

- The harvester now checks command identity, successful relevant edits, execution order and positive test evidence. It suppresses legacy repair claims from the old command grouping heuristic.
- `constant engrams episodes` exposes sealed event addresses and evidence strength. `diagnostics` evaluates bounded facts for six historical case families and the retry fixture. Both are available through `constant_engrams`.
- Optional `constant policy --observe shadow|audit|off` and `constant engrams observations` measure reminder selection and hook dispatch locally. Antigravity rechecks a queued lesson before emitting it. Observation is off by default.
- Replay and Dream now use frozen decision prefixes, randomized complete blocks, per-target paired outcomes and case-level sign tests. Both support `--decision-commit SHA`, `--trials N` and a pre-dispatch `--max-runs N` check. See the [offline Burger Experiment](tests/EXPERIMENTS.md).
- A replacement replay question preserves the automatic cutoff. Historical pinning fails when the input lacks a recorded commit. Missing verification and incomplete comparisons produce inconclusive results.
- Single-handle search and recall report source freshness through CLI and MCP without resealing. Explicit chapter reads stay pinned.
- Lessons can go dormant when dependencies disappear and return on exact restoration. Local withdrawals also silence matching shared copies. Legacy overrules remain final.

## [0.16.2] - 2026-12-10 - Quiet Anchor Pulse, Monorepo Verifiers, & Relaxed Multi-Term Search Fallback

Fixes two live-production friction bugs caught while auditing multi-agent runs on `v0.16.1`:

### Fixed
- **Zero Read-Only `[constant:anchor-pulse]` / Frenzy Nag Spam (`src/hook.rs`):**
  - Added a `last_anchor_pulse_edits` watermark to `SessionState` and gated `[constant:anchor-pulse]` strictly on active mutations (`did_mutate`) advancing by another full `anchor_every` step — eliminating repeat nagging on read-only turns (`read_file`, `ls`, status checks).
  - Gated `[constant:frenzy]` alerts so they only fire on active edits or tool failures (never during read-only inspection).
  - Broadened `is_verifier_tool_call` (strictly executable-token based, zero substring spoofing) to parse monorepo flag prefixes (`pnpm --filter <pkg> build`, `npm --prefix <dir> run test`, `cargo --manifest-path ... test`, `make -C <dir> test`) and recognize `playwright`, `pyright`, `flake8`, `golangci-lint`, `next`, `vite`, `turbo`, `astro`, `deno`, `swift`, `zig`, and `pnpm/bun/yarn exec` so passing builds/tests reliably reset `unanchored_edits = 0`.
- **Transparent Relaxed Multi-Term Search Fallback (`src/alembic/render.rs`, `src/index.rs`, `src/mcp.rs`, `src/lib.rs`):**
  - When a plain multi-word query (no explicit `OR`/`|` and no quotes — e.g. `"vercel supabase deploy architecture stack database"`) produces 0 strict all-term hits, both cross-session FTS5 (`constant search --all`) and single-handle `constant search` / `constant_search` now automatically fall back to ranked partial matches ordered by number of distinct query terms hit (ties broken by BM25 relevance / chronology) and declare `"match_mode": "relaxed_any"` explicitly in JSON (and `· relaxed partial match` in CLI output). Quoted phrases stay strictly exact (`"match_mode": "all_terms"`).

## [0.16.1] - 2026-12-10 - Fast Claude Discovery, Boolean `OR` Search, Unrecorded Body Scout, & Auto-Trigger Skill

Fixes four real-world multi-agent discovery bottlenecks caught while dogfooding `v0.16.0` across live Antigravity + Claude Code sessions:

### Added
- **Unrecorded Session Body Scout (`constant_sessions(contains=...)` & `constant sessions --contains <QUERY>`):**
  - Fast, chunk-streamed, boundary-safe body scout across unrecorded (and recorded) Claude Code, Codex, Antigravity, Gemini, and OpenCode sessions with `--cwd`, `--limit`, and `--scan-limit` CLI parity. Supports `AND`, uppercase `OR` / `|`, and quoted phrases while returning strictly safe metadata + `matched_terms` (zero unredacted secret leaks) and guiding agents straight into `constant_record` -> `constant_search` -> `constant_recall`.
- **Boolean `OR` & Quoted Phrase Search (`src/index.rs`, `src/alembic/render.rs`):**
  - Both cross-session SQLite FTS5 (`constant search --all` / `constant_search`) and single-handle lexical search now support uppercase `OR`, `|`, mixed `AND` + `OR`, and `"quoted phrases"` (while keeping lowercase `"or"` as a normal English search term) and center snippets on the actually matched branch.

### Fixed
- **800x Faster Claude Session Discovery, Zero Subagent Leaks, & Real `cwd` + `/rename` Titles (`src/alembic/mod.rs`, `src/mcp.rs`):**
  - Excluded Claude Code `subagents/` sidecar directories and `agent-*.jsonl` files from `list_sessions` / `list_sessions_limited` (eliminating ~75% sidecar noise on active stores).
  - Replaced full-transcript `root_name()` parsing during `--titles` / `titles: true` with a single bounded `claude_fast_meta` open (<= 96 KiB, UTF-8 boundary safe) that populates exact `cwd`, preserves `/rename` `customTitle` and `aiTitle` (head + tail), and avoids redundant full-file parses on Codex and Antigravity when registry/summary titles already exist.
  - Added `list_sessions_limited` (sort by `mtime` before per-file enrichment) and matched `cwd` in metadata `query` filtering — cutting `constant_sessions(from="claude", all=true, titles=true)` from **20–67s** down to **~25ms**.
- **Automatic Past-Conversation Skill & MCP Triggers (`skills/constant/SKILL.md`, `src/mcp.rs`):**
  - Updated `SKILL.md` and `constant_sessions` descriptions so agents automatically reach for Constant whenever the user asks to read, inspect, or look up past Claude Code, Codex, OpenCode, or Antigravity conversations (even without naming Constant), instead of writing ad-hoc `grep` / Python JSONL scrapers.

## [0.16.0] - 2026-12-09 - Bedrock Hardening, Zero-Bloat FTS5/Stop Hooks, & First-Class Antigravity (`agy`) Carry

Full adversarial bank-grade hardening pass across all 11 subsystems (see `AUDIT.md`, 25/25 findings closed and proven by 20 isolated sandbox repros + 244 Cargo tests):

### Added
- **First-Class Antigravity (`agy`) Carry & Relay (`src/lib.rs`, `src/mcp.rs`, `src/ask.rs`, `src/adapters/mod.rs`):**
  - `constant carry --to antigravity` (or `--to agy`), `constant relay antigravity`, and MCP `constant_carry(to="antigravity")` now work out of the box — compiling a budgeted (`<= 140 KB`, strictly under `agy`'s ~189 KB single-message ceiling) handover seed that preserves Turn 1 goal, verbatim tail, and handover instructions and returns a real resumable `agy -r <conversation_id>` (zero silent truncation or headless MCP permission deadlocks).
- **MCP `constant_dream(mode="verify_engrams")` (`src/mcp.rs`):**
  - Implemented the documented `verify_engrams` mode in `constant mcp`, live-Shepardizing candidate engrams and surfacing concrete `constant dream --verify-engrams` CLI invocations.

### Security & Trust Boundaries
- **Repo `.constant/chip.json` & True-Name Dep Containment (`src/chip.rs`, `src/engram.rs`):**
  - Enforced strict repo-contained regular-file validation (`<= 16 MiB`) on all True-Name dependencies, blocking absolute paths, `..`, escaping symlinks, and device files (`/dev/zero`). `constant chip inspect` now fails closed on tampered digests, and auto-discovered `.constant/chip.json` whispers require non-empty in-repo deps AND exact `LawStatus::GoodLaw` SHA-256 verification.
- **Fail-Closed Policy, Self-Disarm & `PreToolUse` Hardening (`src/hook.rs`, `src/runs.rs`, `skills/constant/SKILL.md`):**
  - Isolated human global `protect_tests` / `protect_paths` from untrusted repo `.constant.json` `allow_paths`, rejected broad wildcards (`*`, `**`), sanitized `rival_hint`, and blocked self-disarm attempts (`.constant.json` case-insensitively, `~/.constant/*` with `~`/`$HOME` expansion, quoted shell tokens, `constant policy|unlock|vow clear|vow set|init --uninstall`, and `sh -c`).
  - Hardened `PreToolUse` shell mutation detection (`rm -rf tests/`, pipes `|`/`|&`, `sh -c`, `git -C`, `cp -t`, `find -delete`, `xargs rm`, attached `word>path`, nested inline python/node/ruby quotes, POSIX symlink-before-`..` path resolution, and symlinked protected test target hashing).
  - Removed `constant policy`/`unlock`/`vow` from `skills/constant/SKILL.md` `allowed-tools` and kept Vow `edits_used` / `unanchored_edits` tracking active even when `doom_loop_breaker: false`.
- **MCP Confinement & UTF-8 Safe Framing (`src/mcp.rs`):**
  - Rejected non-git external `repo` paths (`/etc`, `/dev`, arbitrary out-of-workspace directories), enforced regular-file + 2 MiB limits on `rules_file` and strict containment on `chip_path`, blocked Vow `clear` and weakening `set` over MCP, and replaced `read_line` with UTF-8-safe bounded `read_until`.
- **Complete Secret Redaction (`src/alembic/mod.rs`):**
  - Redacted `metadata.title`, `metadata.extra`, and credential-named JSON object keys directly (`{"password":"..."}`), added coverage for underscore env vars (`AWS_SECRET_ACCESS_KEY=`, `GITHUB_TOKEN=`), vendor prefixes (`github_pat_`, `sk_live_`, `AIza...`, `hf_`, `npm_`, `pypi_`, `xox*`, `ASIA...`), password-only DB URLs (`redis://:pass@127.0.0.1`), and escaped quoted JSON values — while preserving non-secret token counters (`max_tokens`, `input_tokens`, `token: String`).
- **Worktree `--ablate-file` & `unpack` Safety (`src/ask.rs`, `src/trail.rs`, `src/lib.rs`):**
  - Blocked symlink traversal and case-insensitive `.git` targets in `--ablate-file`, and rejected unmapped out-of-vault `snapshot` paths and traversal handles in `constant unpack` / `constant pack`.

### Storage, Concurrency & Durability
- **Zero-Chapter-Bloat `Stop` Hook & Latest-Chapter FTS5 (`src/hook.rs`, `src/index.rs`, `src/alembic/mod.rs`):**
  - Switched `constant hook stop` to ephemeral in-memory scar harvesting (zero chapter files minted on routine turns, 32 MiB cap + mtime/size watermark); preserved `prior_meta.source_sha256` in `distill_dry` so re-consulting handles never mints duplicate chapters.
  - Updated `index::sync_index` to index only the latest chapter per conversation (eliminating $O(T^2)$ FTS5 bloat and 15+ GB WAL stalls) and keep `search_fts` read-only when engrams are unchanged.
- **SQLite Concurrency, Atomic Locking & Compliance Purge (`src/index.rs`, `src/hook.rs`, `src/trail.rs`, `src/purge.rs`, `src/alembic/formats/mod.rs`, `src/alembic/sha256.rs`):**
  - Added cross-process `IndexLock`, moved `PRAGMA busy_timeout = 10000` ahead of `WAL`, and stopped unlinking live `index.sqlite` on `SQLITE_BUSY`.
  - Made `tmp_sibling` unique per PID + atomic sequence with parent-dir `fsync`, added `HookFileLock` across `unlocks`, `vows`, `tamper`, and `sess-*` RMW paths (closing `--once` TOCTOU double-spend), repaired torn `trail.jsonl` tails + `sync_all()`, enabled `secure_delete` + `VACUUM` + verified `wal_checkpoint(TRUNCATE)` on `purge`, kept `purge --dry-run` strictly read-only, and switched `sha256::hex_file` to 64 KiB streaming.
  - Stopped `constant replay --turn K` from overwriting the canonical Dry Master via `ephemeral_snapshot: true`.

### Fixed
- **Init & Config Parsers (`src/init.rs`, `src/integration.rs`):** Fixed `edit_codex_toml` on inline `#` comments, spaced `[ features ]`, `[1, 2]` arrays, and triple-quoted strings; added JSONC stripping for OpenCode `opencode.json`; added Codex `exec_command|shell|shell_command` and Agy `create_file|delete_file` matchers; aligned `integration.rs` to `~/.gemini/config/mcp_config.json`.
- **Codecs, Triage, Severed, Rewind & Usage (`src/alembic/`, `src/ask.rs`, `src/replay.rs`, `src/usage.rs`, `src/runtime.rs`):** Detected Codex tool errors accurately; preserved live pre-tail errors in `Severed` & Frenzy without resurrecting resolved errors; kept Turn K tools on `rewind`; forced isolated worktrees for `--pin-commit`; skipped `append_refresh` on non-`Full` `--render`; fixed Unicode `match_snippet` panic and CJK char-count truncation; added collision-safe Claude `tool_use.id` hashing; wired `opencode --agent plan` for `--isolate readonly` and OpenCode post-run usage re-export; fixed Gemini/OpenAI/Codex cached-token subtraction and Claude anonymous summary deduplication; added process-group grandchild teardown across `ask`, `plugin`, and `acp`.
- **Hooks, Engrams, Dream & Host (`src/hook.rs`, `src/engram.rs`, `src/dream.rs`, `src/host.rs`):** Eliminated false-positive line-429 quota cliffs, exit-0 stderr loop-breaker trips, substring verifier spoofs, and distinct-edit oscillation alerts; filtered non-verifier scar noise, scrubbed local paths from scar summaries, and stopped `upsert_engram` from resurrecting `Overruled` scars; upgraded `dream` rule parsing (CommonMark code fences + preamble) and pass-rate grading; tagged `host.rs` PTY events by session generation and added 80ms `Esc` flush during active streaming.

## [0.15.1] - 2026-12-07 - Native Antigravity (`agy`) Subconscious `injectSteps` Delivery & Hook Matcher Parity

### Fixed
- **Native Antigravity (`agy`) Subconscious Injection (`src/hook.rs`, `src/init.rs`):**
  - Added `constant hook pre-invocation` and `constant hook post-invocation` handlers so True-Name scar whispers, Anchor Pulses, Frenzy Alerts, doom-loop breakers, and quota-cliff advisories queued on `PreToolUse` / `PostToolUse` are delivered natively into Antigravity's model trajectory via `{"injectSteps":[{"systemMessage":{"systemMessage":"..."}}]}` (drained once cleanly on the immediate next step with empty `stderr`, instead of dropping into `stderr` where `agy` does not feed it to the model).
  - `PreInvocation` tracks `lastUserInput` changes and closed-turn transitions (`Stop`) to advance monotonic `turn_epoch` natively on Antigravity (which has no `UserPromptSubmit` event).
  - Updated `constant init` Antigravity wiring (`~/.gemini/config/hooks.json`) from 4 events to all 6 native events (`SessionStart`, `PreToolUse` now matching `read_file|view_file` in addition to edit/write/command tools, `PostToolUse`, `PreInvocation`, `PostInvocation`, `Stop`).
  - Fixed Antigravity MCP config path in `constant init` and `constant doctor` to `~/.gemini/config/mcp_config.json` (Antigravity's canonical global MCP config path, with backwards-compatible detection & uninstall cleanup for legacy `~/.gemini/antigravity-cli/mcp_config.json`).
- **Claude Code & Codex Hook Matcher Parity (`src/init.rs`):**
  - Added `Read` to `PreToolUse` matchers so True-Name Shepardized scar whispers fire when reading a scarred file before edits begin.
  - Added `Bash` to `PostToolUse` matchers so passing verification commands (`cargo test`, `pytest`, `npm test`, `go test`, etc.) reset `unanchored_edits = 0` accurately.

## [0.15.0] - 2026-12-07 - Subconscious Cognitive Kernel: True-Name Engrams, Severed Innie, Executable Vows, Thymic Dream Gate, & Portable Pluto Chips

### Added
- **Wave A — Subconscious Reflexes (`src/alembic/render.rs`, `src/ask.rs`, `src/hook.rs`, `src/lib.rs`):**
  - **`RenderMode::Severed` (`--render severed` / `--sever`) & `--compare-severed`:** Strips 100% of prior assistant narrative and rationalizations while preserving strictly Turn 1 root goal, `is_constraint_turn` directives, latest unresolved failing tool output, and live git ground truth. `constant ask --compare-severed` races the normal projection against a parallel Severed Innie arm (`<target>@severed`) inside isolated RAII worktrees to break Reasoning Fixation.
  - **Deterministic Frenzy Score (`0..=100`), Anchor Pulse, & Sterile Cockpit Compaction:** Tracks `unanchored_edits` and `frenzy_score` deterministically in `<5ms` (`$0` LLM spend) inside `PostToolUse` / `PostToolUseFailure` hooks (resetting `unanchored_edits` automatically on verifier commands like `cargo test`, `pytest`, `npm test`, `go test`), emitting single-shot `[constant:anchor-pulse]` and `[constant:frenzy]` advisories without double-firing on epochs already handled by the doom-loop breaker. When `frenzy >= 60`, `compile_compaction_spine` switches to **Sterile Cockpit** mode (Turn 1 + constraints + active Vow + live error + up to 2 `GOOD_LAW` repo scars). Exposed in `constant audit` (`frenzy` telemetry) and `constant policy` (`--anchor-every`, `--frenzy-threshold`, `--whispers`, `--auto-sever`).
  - **Executable Vows (`constant vow set|show|clear`):** Task-scoped repo contracts (`~/.constant/vows/vow-<16hex>.json`) supporting `only_touch`, `forbid`, `anchor_every`, `strict_anchor`, `max_edits`, `expect`, `falsifier`, and `ttl`, enforced live in `<5ms` inside `PreToolUse` across Claude Code, Codex (`apply_patch`), and Antigravity (`agy`).
- **Wave B — True-Name Shepardized Engrams & Just-in-Time Somatic Whispers (`src/engram.rs`, `src/index.rs`, `src/hook.rs`, `src/purge.rs`):**
  - **Canonical Engram Store & Derived SQLite Mirror:** Stores redacted, repo-fenced (`repo_root` A.T. Field) `Engram` records (`Scar`, `Dissent`, `Prior`, `Reflex`) with `TrueNameDep { file_path, blob_sha256, symbol_hint, commit_sha }` in `flock`-guarded `~/.constant/engrams.jsonl`, mirrored into `~/.constant/index.sqlite` (`schema: constant-fts5/v2` `engrams` + `engram_deps` tables). Expunging a Dry Master via `constant purge` atomically prunes dependent engrams from both `engrams.jsonl` and `index.sqlite`.
  - **Zero-LLM Mechanical Scar Harvester:** Automatically extracts resolved failure→edit→fix arcs, repeated failure traps, and user-corrected rejections into `Scar` / `Dissent` engrams on `constant record` and `constant hook stop`.
  - **Sub-5ms Live Shepardizing & Silence-by-Default Whispers:** On `PreToolUse` reads and edits, live-verifies matching repo engrams against on-disk `blob_sha256` (`GOOD_LAW`) and `symbol_hint` (`DISTINGUISHED`); incompatibly mutated or deleted targets cascade silently to `OVERRULED` (0 chars injected, zero ghost-limbs). Active whispers stay strictly `<= whisper_budget_chars` (default `320`, max `2`/turn, session-deduplicated) with exact `constant_recall` coordinates. Managed via `constant engrams [list|add|overrule|shepardize|harvest]`.
- **Wave C — Thymic Dream Gate & Multi-Trial Subtractive Rule Linter (`src/dream.rs` — `constant dream`):**
  - `constant dream --harvest` (`$0` default): harvests mechanical scars across archived Dry Masters and live-Shepardizes existing engrams.
  - `constant dream --audit-rules <FILE> --trials N` & `--verify-engrams`: runs multi-trial blinded counterfactual isolated-worktree arms (baseline without rule/engram vs. candidate with rule/engram) under `--protect-tests` and `--verify-cmd`, emitting non-destructive `KEEP` / `BLOAT` / `HARMFUL` / `INCONCLUSIVE` rule verdicts with pass-rate & token deltas (never silently rewriting `CLAUDE.md`/`AGENTS.md`), promoting verified lift (`dream_verified = true`), and apoptosing regressions into `~/.constant/killed-dreams.jsonl`.
- **Wave D — Git Cognitive Lockfile (`.constant/chip.json`), Portable *Pluto* Chips, 1-Command Severed Rescue, & 12-Tool MCP Parity (`src/chip.rs`, `src/lib.rs`, `src/mcp.rs`):**
  - **Git Cognitive Lockfile (`constant chip sync|check` + `PreToolUse` auto-discovery):** `constant chip sync` deterministically merges and signs active `GOOD_LAW`/`DISTINGUISHED` scars into `<repo>/.constant/chip.json` (preserving teammate scars, zero raw transcripts in Git, zero timestamp churn when unchanged). Teammates automatically receive `~13ms` `$0` `PreToolUse` whispers straight from `.constant/chip.json` after `git pull` (tampered chips fail closed to 0 bytes), and `constant chip check --strict [--prune]` acts as a `<50ms` `$0` CI gate retiring stale scars on code changes.
  - **1-Command Severed Rescue (`constant rescue`):** Auto-detects the freshest active session in `cwd`, seals the Dry Master, strips 100% of prior assistant rationalizations (`RenderMode::Severed` or `--compare-severed`), runs in an isolated git worktree with `--protect-tests` ON by default, and optionally applies the verified untampered winner via `--apply`.
  - **Portable Cognitive Chips (`constant chip export|inspect|diff|graft`):** Exports redacted, SHA-256-signed, True-Name-anchored `constant-chip/v1` skill/scar capsules with local paths stripped; `inspect` and `graft` verify digest integrity loudly and live-Shepardize against the target repository before grafting only `GOOD_LAW` / `DISTINGUISHED` engrams.
  - **12 Token-Budgeted MCP Tools (`constant mcp`):** Upgraded from 9 to 12 in-process tools (`<= 4,000`-char default budget + self-recovering AX errors): added `constant_vow`, `constant_engrams` (including `sync_chip`, `check_chip`, `export_chip`, `inspect_chip`, `graft_chip`), and `constant_dream`, plus `sever` and `compare_severed` on `constant_ask`.

## [0.14.0] - 2026-12-05 - Autonomic Nervous System Hooks, One-Command `constant init`, & Agentic Prefrontal Cortex MCP Parity

### Added
- **Stateless Autonomic Hook Engine (`src/hook.rs` — `constant hook <event>`):** Zero-dependency sub-20ms hook handler natively speaking **Claude Code** (`snake_case` + exit-2 stderr), **Codex CLI** (`snake_case` + `apply_patch` + hash-stable commands), and **Antigravity (`agy`)** (`camelCase` JSON stdout contracts):
  - **Lossless Compaction Immunity (`pre-compact` + `session-start-compact`):** Seals a redacted SHA-256 Dry Master + syncs SQLite FTS5 right before compaction and injects a tightly budgeted (`<= 4,000`-char) compiled triage v2 cognitive spine (Turn 1 root goal + pinned user constraints + unresolved live errors + exact `constant_recall` / `constant_search` pointers) straight into the fresh post-compaction window, with cwd handoff fallback when compaction mints a new session ID.
  - **Fail-Closed Live Test-Integrity Guard (`pre-tool-use`):** Enforces `ProtectConfig` live during normal coding across `Edit`/`Write`/`MultiEdit`/`apply_patch`/`edit_file`/mutating `Bash` commands (while allowing test runners like `cargo test` and `pytest`), wired with `onFailure: "block"` and deterministic exit code `2` (or `{"decision":"deny"}` on `agy`), logging every intercepted attempt to `~/.constant/hook-state/tamper-ledger.jsonl`.
  - **Deterministic Doom-Loop & Quota-Cliff Circuit Breaker (`post-tool-use`, `post-tool-failure`, `user-prompt-submit`, `stop`):** Monotonic `turn_epoch`/`closed_epoch` state machine (immune to trailing async `PostToolUse` events arriving after `Stop`) detecting 3× normalized error invariance, oscillating file edits, and 429/usage-cap quota cliffs; emits single-shot recovery directives pointing agents straight to `constant_ask`, `constant_rewind`, or `constant relay`. Includes `CONSTANT_HOOK_DEPTH=1` recursion guard propagated automatically by `src/ask.rs`.
  - **Hash-Safe Policy & Audited Unlocks (`constant policy`, `constant unlock <PATH|--tests> [--once] [--ttl SECS]`):** Manages `~/.constant/policy.json` (plus repo `.constant.json`) without mutating Codex hook hashes, and grants audited single-use or time-bounded exemptions when test contracts legitimately need updating.
- **One-Command Agentic Ignition (`src/init.rs` — `constant init` & upgraded `constant doctor`):** Atomically wires lean `constant mcp`, installs `SKILL.md`, registers hash-stable fail-closed hooks across Claude Code (`~/.claude/settings.json` + `~/.claude.json`), Codex CLI (`~/.codex/hooks.json` + line-preserving `~/.codex/config.toml`), Antigravity (`~/.gemini/config/hooks.json` + `mcp_config.json`), and OpenCode (`opencode.json`), preserves all foreign user hooks/servers/comments untouched, syncs SQLite FTS5, and supports `--dry-run`, `--guard-tests`, `--uninstall`, and `--json`. `constant doctor [--json]` now audits full autonomic wiring health and fail-closed guard status.
- **Agentic Prefrontal Cortex MCP Parity & 2026 AX Discipline (`src/mcp.rs`):**
  - Promoted **`constant_rewind`** and **`constant_runs`** (listing saved runs or inspecting `run_id: "latest"` with Cognitive Receipts + live `PreToolUse` `blocked_tamper_attempts`) into `constant mcp` (9 lean tools total with MCP `annotations` hints).
  - Enforced a **valid-JSON `<= 4,000`-char default response budget** (`max_chars`, `0` = uncapped opt-in) with concrete `budget.next_call` pagination cursors across MCP outputs.
  - Upgraded all MCP tool errors to **self-recovering structured AX contracts** (`{ ok: false, tool, code, error, recovery_action, example_call }`), plus automatic FTS5 sync on `constant_record`.

## [0.13.0] - 2026-12-05 - Tamper-Proof Verifier, Cognitive Receipts, SQLite FTS5 Index, Compiler Triage v2, 1-Command Relay & Blinded Ablation

### Added
- **Tamper-Proof Verification Guard (`--protect-tests`, `--protect-paths`, `--restore-protected`):** Snapshots SHA-256 hashes of protected test/path files before candidate execution inside `constant ask`, `constant rewind`, `constant replay`, and MCP `constant_ask`. Any modification, deletion, or addition of protected files marks `verify.tampered = true` and forces `verify.passed = false`, defeating reward-hacking test edits (`arXiv:2610.12822`, `arXiv:2610.03055`). Optional `--restore-protected` restores tampered files from git `HEAD` before running `--verify-cmd`.
- **Persistent Run Archive, `constant apply`, `constant runs`, & Cognitive Receipts:** Consultation runs with patches or verification persist atomically under `~/.constant/runs/<run-id>/` (full untruncated `git diff --binary HEAD`, SHA-256 digests, redacted `run.json`, and PR-ready Markdown `receipt.md`). `constant apply <run-id|latest> [TARGET] [--receipt] [--dry-run] [--force]` verifies patch integrity and tamper status, refuses tampered/failing candidates without `--force`, checks cleanliness via `git apply --check`, applies the winning diff, and prints a Cognitive Receipt.
- **Exact Per-`<harness>:<model>` Token & Cache Receipts (`src/usage.rs`):** Extracts real input, output, cache-read, cache-creation, reasoning tokens, and `cache_hit_pct` deltas directly from Claude JSONL (deduplicated by `message.id`), Codex JSONL `token_count`, OpenCode JSON, Antigravity `stream-json`, and plugin/ACP JSON responses into `ask`, `replay`, `apply`, and MCP outputs.
- **Derived Local SQLite FTS5 Index (`constant index` + `constant search --all`):** Rebuildable, incrementally synced `~/.constant/index.sqlite` FTS5 materialized view over `~/.constant/snapshots/` (zero new dependencies; uses bundled `rusqlite`). Enables sub-millisecond BM25-ranked cross-session search via `constant search --all <query>` and MCP `constant_search(all: true)`, with zero-false-negative substring fallback and automatic ghost pruning on `constant purge`.
- **Compiler-Grade `--render triage` v2 (`src/alembic/render.rs`):** Adds two deterministic zero-LLM compiler passes over the Dry Master: **Kildall dead-store elimination** pruning superseded duplicate file-read tool outputs (keeping the newest read live) and **resolved-error folding** collapsing obsolete failures once a later passing run of the exact same command/action succeeds while keeping live unresolved failures 100% verbatim. Tracked in `CarryReceipt.{superseded_reads, resolved_errors}` and previewed in `constant audit`.
- **1-Command Usage-Cliff Rescue (`constant relay [--to] RT`):** Auto-detects the most recently active session in `cwd` across readable runtimes, seals the Dry Master, applies compiler-grade `--render triage` v2 + `--with-tools`, attaches redacted live `git status` / `diff --stat` ground truth (`[constant: live working tree]`), and materializes a resumable session in the rival harness (`--exec` jumps straight in).
- **Blinded Ablation & Render-Comparison Engine (`constant replay --ablate-file` + `--compare-renders`):** Runs crossed isolated-worktree arms (`baseline` vs `ablated`, and `full` vs `paged` vs `triage`) without touching the parent repository, emitting deterministic `HELPS` / `HURTS` / `NEUTRAL` verdicts, pass-rate deltas, token deltas, and projected character savings.

### Fixed
- Claude Code session discovery (`find_child_session`) now resolves canonicalized symlink paths (e.g., macOS `/var` <-> `/private/var`) and falls back to peeking recorded transcript `cwd`, fixing auto-detection inside symlinked workspaces.
- Bare `Bearer <token>` redaction now distinguishes real credentials (digits, token punctuation, base64/mixed-case/long keys) from ordinary English prose like `"bearer tokens"` or `"bearer auth"`, while `Authorization:` headers and `bearer=`/`bearer:` assignments remain unconditionally redacted.

## [0.12.0] - 2026-12-04 - Anti-Compaction Triage, Trajectory Rewind & Model × Harness Matrix

### Added
- **Typed Anti-Compaction Projection (`--render triage`):** Deterministic zero-LLM projection layout on `carry`, `ask`, `replay`, `rewind`, and MCP (`constant_carry`, `constant_ask`) that pins Turn 1 + constraint/decision user turns verbatim, rescues earlier failing tool outputs (`is_error == true`), collapses bulky passing tool outputs (`> 400` chars) in the recent tail into exact `constant recall <handle> chNN <T> --tools` pointers, and self-cleans all synthetic `[constant: ...]` blocks on re-carry. The sealed Dry Master remains completely intact. Receipt now reports `pinned` and `triaged_tools`.
- **Trajectory Time-Travel & Rewind (`constant rewind` + `--until-turn K`):** Top-level `constant rewind <SESSION|HANDLE|PATH> --turn K` command plus `--until-turn K` on `carry`, `ask`, and MCP (`constant_carry`, `constant_ask`). Always seals the full unedited Dry Master first, then slices projections cleanly after 1-based Turn K (preserving paired tool events through Turn K), forcing a fresh fork so prior projections are never overwritten. Supports both native fork carry and headless multi-target / `--pin-commit` / `--verify-cmd` rewind consultations.
- **Objective `Model × Harness` Cross-Matrix Benchmarking (`<harness>:<model>` + `--verify-cmd`):** `--to` / `--targets` on `ask`, `replay`, `rewind`, and MCP `constant_ask` now accept `<harness>:<model>` cells (e.g. `claude:sonnet,claude:opus,codex:o3,agy:gemini-3-pro,opencode:deepseek/deepseek-chat`), placing `--model` in each CLI's verified flag position and deduplicating by `(harness, model)`. Optional `--verify-cmd <CMD>` (`--verify-timeout SECS`, default `60`) executes inside each target's workspace/ephemeral worktree before cleanup, emitting structured `verify` pass/fail outcomes, `DivergenceReport.{verify_passed_by, verify_failed_by, verify_differs}`, and `replay` per-target `verify_passed`/`verify_failed` tallies.

### Fixed
- `constant sessions` default runtime scan now includes `antigravity` alongside `codex`, `claude`, `opencode`, and legacy `gemini`.

## [0.11.0] - 2026-12-04 - First-Class Antigravity (`agy`) Support

### Added
- **First-class Antigravity (`antigravity` / `agy`) built-in codec:**
  - Native read-only session discovery via `~/.gemini/antigravity-cli/conversation_summaries.db` (filtering subagents by `nesting_depth = 0`, matching `workspace_uris` with URI percent-decoding) and full transcript parsing from `brain/<id>/.system_generated/logs/transcript_full.jsonl` (fallback `transcript.jsonl`), pairing `PLANNER_RESPONSE.tool_calls` 1:1 with `GENERIC` results/errors, preserving model metadata, and emitting `thinking` blocks as `Reasoning` so Alembic drops and accounts for them.
  - Native headless `constant ask --to antigravity` (or `--to agy`) streaming the compiled Dry Master over `agy --input-format stream-json --output-format stream-json --disable-slash-commands`, returning a real resumable `agy -r <conversation_id>`, with verified read-only mode (`--mode plan --sandbox`) under `--isolate readonly` and full ephemeral git worktree isolation under `--isolate worktree`.
  - Native integrations: `constant integration install antigravity` (syncs `~/.gemini/skills/constant/SKILL.md`), `constant integration mcp-config antigravity` (`agy mcp add constant constant mcp`), `constant doctor` (`agy --version` + brain store check), `constant sessions --from agy`, `constant ps` detection, and `constant_sessions` MCP inclusion.
- **`constant harnesses` CLI alias** for `constant runtimes` (zero breaking changes).

### Changed
- Promoted **Antigravity (`agy`)** as the 4th headline built-in alongside Codex, Claude Code, and OpenCode, keeping **Gemini CLI** working cleanly as a legacy read-only source.

## [0.10.0] - 2026-12-04 - Dry Master, Universal Runtimes, Multi-Mind Ask, MCP & Replay

### Added
- **Dry Master record (`schema: "constant/v2"`):** Every `carry`, `ask`, and
  `record` now seals the full redacted conversation *plus* tool calls and
  outputs (up to 64 KB per output), persisted `CarryReceipt`, `source_sha256`,
  and subconscious stamp (runtime, model, platform version, git branch/commit)
  under `metadata.extra["constant"]`. Native projections derive downward via
  `project_from_dry()` without ever thinning the sealed snapshot.
- **`constant record` & `constant search` (and `recall --tools --json`):**
  Idempotent Dry Master sealing by `source_sha256` (safe for passive
  `PreCompact`/`SessionEnd` hooks) and deterministic zero-LLM lexical search
  across turns and tool events returning exact `recall` addresses.
- **Universal 3-tier runtime adapter layer (`constant runtimes`):** Built-in
  native codecs (now including verified headless `opencode run --session` ask
  support), a zero-dependency **ACP** JSON-RPC 2.0 stdio execution bus
  (`~/.constant/runtimes.json`, auto-cancelling headless permission prompts),
  and external `constant-adapter-<name>` 4-verb JSON/stdio plugins, plus a
  reference OpenAI-compatible/Ollama plugin in
  `examples/constant-adapter-openai-compat.py`.
- **Parallel multi-mind `constant ask` with isolation & divergence:** In-process
  execution (no self-subprocess), multi-target `--to codex,claude,opencode`
  fan-out via `std::thread::scope`, RAII-guarded ephemeral git worktree
  isolation (`--isolate worktree`, mirroring uncommitted tracked diffs and
  capturing each runtime's `files_touched` + unified `patch_diff`), verified
  `--isolate readonly` flags, and deterministic zero-LLM divergence reporting.
- **Native stdio MCP server (`constant mcp`):** Zero-dependency JSON-RPC 2.0
  stdio MCP server exposing 7 in-process tools (`constant_runtimes`,
  `constant_sessions`, `constant_record`, `constant_search`, `constant_recall`,
  `constant_carry`, `constant_ask`) plus `constant integration mcp-config`.
- **Counterfactual differential replay (`constant replay`):** Replay archived
  Dry Masters (handles, snapshots, or corpus directories) from Turn K or `auto`
  (truncating before the final user turn and capturing `baseline_answer`) across
  candidate runtimes in parallel with optional `--pin-commit` worktree checkout
  and atomic JSON benchmark reports.
- **Enterprise governance (`constant purge` & `flock` ledger lock):** Atomic
  expungement by handle, `--match-sha`, or `--older-than` strictly confined to
  `~/.constant/snapshots/` and `~/.constant/trail.jsonl`, plus exclusive
  advisory `flock` locking on ledger writes.
- **Reusable Rust library crate (`src/lib.rs`)** alongside the `constant`
  binary, and **`VISION.md`** documenting the Studio Re-Amping architecture.

### Changed
- **Enhanced `constant trail` explorer:** Fixed chapter volume resolution to
  read exact ledger snapshot paths, added Dry Master metadata banner, `Tab`
  toggle between `[turns only]` and `[turns + tools]`, and consultation chapter
  display (`from ⇢ to`).
- **Agent-first CLI hierarchy:** `constant --help` and `README.md` now lead with
  `ask`, `mcp`, `replay`, `runtimes`, `record`, `search`, `recall`, `carry`, and
  `purge`, while keeping `constant host` / `constant resume` working cleanly as
  an optional terminal mode.

## [0.9.0] - constant ask, and Codex 0.167

### Fixed
- **Carried threads resume on Codex 0.167 with any provider.** Codex 0.167
  refuses to resume a thread whose saved provider differs from the one in use
  ("This chat uses openai, but your current provider is deepseek"). Constant
  stamped every carried thread `openai`, so anyone running Codex on another
  provider could not resume a carry. Carried threads now name no provider and
  resume on whichever one you run. Carry again to repair a thread written by
  an older Constant.
- **Gemini 0.67 history patches are read.** 0.67 records a history sync as a
  `$patch` record; the reader ignored it, so patched-in replies and tool
  results were missed. Turns Gemini trims from its own view stay in the carry,
  as before.

### Validated
Each target was made to resume a carried session and answer a planted fact,
a tool output and a tool failure (see the playbook in `src/alembic/mod.rs`).
- **Codex 0.167** (0.167.0): carry in with tools, a refresh carry with a
  changed fact, and its own turns read back in order. Two real 0.167 sessions
  with freeform tools carried into Claude Code. 0.167's client-side tool
  outputs have no call id; they are dropped and counted in the receipt.
- **Claude Code 2.1.321**: answered from a Codex-written thread and an
  OpenCode-written one. Its new `api-request` records are not conversation
  and are skipped.
- **OpenCode 2.2** (2.2.6): carry in with tools through `session import`, and
  a session 2.2.6 wrote itself carried into Codex and Claude Code. `doctor`
  now accepts the whole `2.x` line.
- **Gemini 0.67 was not run.** Its format was read from the package source
  and covered by a fixture. The validated line stays `0.50.x`.

### Added
- **`constant ask` for agent-to-agent consultation.** An agent can fork its
  current conversation into Codex or Claude Code, send a question headlessly,
  and receive the target runtime's answer as text or JSON. The question travels
  over stdin rather than argv; the source and any existing target projection
  are never modified. Each ask is a fresh recorded fork, and provider failures
  return machine-readable JSON in `--json` mode. Checked live against Codex
  0.167 and Claude Code 2.1.321. Codex only answers inside a git repository
  or a directory it trusts; elsewhere the ask fails with Codex's own message.

## [0.8.3] - constant integration install

### Added
- **`constant integration install claude|codex|opencode|all`.** Installs the
  agent guide as a skill in each runtime's own skills folder, so an agent
  running there knows how to use Constant without being told. `constant
  integration` shows what is installed where and flags a guide left over from
  an older Constant; `uninstall` removes it. Only Constant's own guide is ever
  replaced or removed. Verified: Claude Code 2.1.289, Codex 0.165 and
  OpenCode 2.0.28 each list the installed skill.
- `--help` now ends with a short section for agents, pointing them to
  `constant --skill` only when their task involves Constant.

## [0.8.2] - A built-in guide for agents

### Added
- **A built-in guide for agents.** `constant --skill` prints a skill file
  that teaches an agent CLI to use Constant itself: carry its own thread with
  `$CLAUDE_CODE_SESSION_ID` or `$CODEX_THREAD_ID`, read the JSON result and
  receipt, fork with `--new`, find and recall earlier conversations, and the
  rules to follow. It is built into the binary, so it matches the installed
  version; the same file is in the repo at `skills/constant/SKILL.md`.

## [0.8.1] - Claude model follows your default; Codex 0.165

### Fixed
- **A carried Claude session resumed on an old model.** Claude Code resumes on
  the model named in the session's last reply, and Constant wrote a fixed
  `claude-opus-4-8` on every reply it carried in, so a carry from Codex or
  OpenCode came back on Opus 4.8 whatever your default was. Carried replies
  now use Claude Code's own `<synthetic>` marker, and the resume follows your
  Claude Code default (settings or `/model`), so new models are picked up
  without a Constant release. To pin one, set `CONSTANT_CLAUDE_MODEL` (an
  alias such as `sonnet`, or a full id): Constant passes `--model` when it
  launches Claude and adds it to the printed resume command.

### Changed
- **Codex 0.165 validated** (0.165.0, no new record types; same real checks
  as 0.164 below).
- **Codex 0.164 validated.** Its new session records are runtime scaffold
  (`world_state`, `additional_tools`) or messages between subagents
  (`agent_message`), and none of them belong to the conversation, so the
  codec needed no change. Validated on 0.164.0: a carried session with tools
  (one failed) resumed and answered; a return carry with a changed fact
  refreshed the same thread and was answered; Codex's own turns carried back
  out in order; a real 0.164 session with freeform tools carried into Claude
  and was answered.

## [0.8.0] - OpenCode 2.x and tool-history fixes

### Added
- **OpenCode 2.x.** OpenCode 2.0 replaced its session format, its commands
  and its tables, so carries into and out of it failed on 2.0. Constant now
  reads and writes the 2.x shape (typed messages; tool output as a content
  list; failures as a structured error), runs `opencode session
  import|export --standalone`, and reads the `session_v2` /
  `session_message` tables. OpenCode 1.x keeps working through the old path,
  chosen by the installed version. Validated on 2.0.28: carries in both
  directions, resumed by the real runtimes.

### Fixed
- **Carrying Codex tools into Claude broke the resume.** Codex's freeform
  tools (`custom_tool_call`) store their input as a plain string, and Claude
  rejects any tool input that is not an object (`API Error 400 ...
  tool_use.input: Input should be an object`). Non-object input is now
  wrapped as `{"input": ...}`.
- **Carried tool history is valid for every target.** Each tool result now
  follows its call directly (Codex logs parallel calls as call, call, output,
  output), and a call that never got a result, such as a switch while a tool
  was still running, is dropped and counted under `dropped_tools` instead of
  being sent unanswered.
- **OpenCode 2.x's version was not detected** (`opencode v2.0.28`), so
  `constant doctor` and the version warning saw no OpenCode at all.

## [0.7.0] - Runtime catch-up

Codex, Claude Code, OpenCode and Gemini all moved since 0.6.1 (codex 0.145 →
0.162, claude 2.1.220 → 2.1.289, opencode 1.17 → 1.18, gemini 0.40 → 0.50).
Every codec was re-studied against what each runtime writes today, and every
target was re-validated by having the real runtime resume a carried session
and answer from it.

### Fixed
- **Claude: the runtime's own turns were carried as yours.** Claude Code marks
  what it writes on the user's side with `isMeta`, `isCompactSummary`, or a
  non-human `origin`: `/model` and other local-command caveats and output,
  skill bodies, hook feedback, background-task notices, compaction summaries,
  peer messages. Constant now drops those (and their older wrapper prefixes)
  and counts them under `dropped_scaffold` in the receipt. A real session went
  from 32 carried "user" turns (most of them injected; the `/model` caveat
  became the title) to exactly the 11 the user typed.
- **Claude: prompts typed mid-turn were silently dropped.** They are filed as
  `queued_command` attachments, not user records; they now carry (a repeat of
  the same prompt is folded).
- **Claude titles** follow Claude's own order: custom title, then its AI title,
  then the first real prompt (a `<pasted_content>` wrapper is unwrapped).
- **Claude project folders** use Claude's exact naming rule, including its
  truncate-and-hash for paths over 200 characters and UTF-16 handling.
- **Codex: its own shell tool was invisible.** `custom_tool_call` (codex's
  `exec` tool) now maps to tool calls/results, so `--with-tools` carries them
  and the receipt counts them. The model is read from `turn_context` (the
  provider name was reported as the model).
- **Codex: a switch back could wake the pre-carry thread.** Codex ≥ 0.156 runs
  threads in a shared background daemon that keeps them in memory after their
  client exits; hosted codex children and printed resume commands now use
  `--no-daemon` (only where the installed codex supports it).
- **Codex: threads codex now owns are never rewritten.** Codex promotes threads
  to paginated history (indexed by byte offset and line ordinal), and a live
  codex holds a writer lock on every thread it has open. A carry into a
  projection in either state now mints a fresh projection instead of rewriting
  or appending (the old one is left untouched), and the receipt says so.
- **Codex registry rows** look like native interactive threads on newer schemas
  (originator, thread source, display name, model) and refresh their recency,
  so a refreshed projection rises in codex's own picker. The session-index name
  is the trail name, so `codex resume <name>` finds it. Projections no longer
  carry a placeholder `base_instructions` that codex could resume as the system
  prompt.
- **OpenCode: carrying out of any real-sized session failed.** `opencode
  export` truncates when its stdout is a pipe; the export now goes to a file and
  exactly one complete JSON value is parsed (a truncated export fails loudly).
- **OpenCode: every refresh duplicated the conversation.** `opencode import`
  only inserts, so re-importing into the same session added a second copy (a
  939-turn thread held 1,774 messages). Each carry into opencode now mints a
  fresh projection.
- **OpenCode ordering:** messages get strictly increasing times and parts get
  opencode-style ascending ids, so the imported thread reads back in order.
  Tool parts use the exact shapes import validates; imports run from the
  conversation's own directory; subagent and archived sessions are no longer
  picked up as "the active session"; failed tools keep their error text and
  opencode's synthetic text parts are skipped.
- **Gemini 0.50 sessions read as empty.** The `.jsonl` session log (0.39+) was
  detected as a Claude file and exported 0 messages. The reader now folds the
  log the way gemini does (in-place updates, `$set` patches, `$rewindTo`),
  skips gemini's injected preamble and subagent sessions, and recovers the cwd
  from `.project_root`. When gemini compresses a chat and rebuilds its history,
  turns already read are kept rather than shredded.
- **`constant ps` over-counted.** A codex launcher and its native binary were
  two rows, and codex daemons and the ChatGPT app's embedded codex were listed
  as conversations.

### Validated
- Codex `0.145` → `0.162`, OpenCode `1.17` → `1.18`, Gemini `0.40` → `0.50`;
  Claude stays `2.1` (2.1.289). See `SUPPORTED_*` in `src/alembic/mod.rs`.

## [0.6.1] - Runtime revalidation

Maintenance release: no code changes beyond the validation pins.

### Validated
- **Codex `0.144` → `0.145`.** The continue-eval drift matrix went 36/36
  verbatim message-by-message identical across every source→target pair on live
  codex 0.145.0 and claude 2.1.220 (opencode 1.17.3). Claude remains within its
  validated `2.1` line, revalidated on 2.1.220.

### Known
- **Gemini 0.50 changed its store format** (named `tmp/` session dirs replacing
  `sha256(cwd)` keying, plus a new `logs.json` schema) and Constant's reader
  does not detect those sessions — carrying FROM a 0.50-era gemini session is
  not possible until the codec is updated after a real format study.
  `SUPPORTED_GEMINI` deliberately stays `0.40` and `doctor` warns. Sessions
  written by gemini 0.40 and earlier still read fine.

## [0.6.0] - Append-refresh

### Added
- **Append-refresh on return-switches.** When you switch the live runtime back
  to one you already used — headless (`constant carry`) or live (`Ctrl-B`) —
  Constant now keeps that runtime's existing projection **byte-for-byte** and
  **appends only the foreign segment** (the turns added in the other runtime
  while it was away), instead of rewriting it wholesale from the other runtime's
  thread. The returning runtime's own turns stop losing fidelity each
  round-trip. Fallback-guarded — a codec/boundary gate falls back to the
  wholesale rewrite on any miss — and record-first, so it's strictly
  never-worse-than-today. Claude and Codex append; OpenCode and Gemini always
  fall back (their stores can't append in place). Surfaced as a new
  `append-refresh` ledger mode in `route`/`audit`.

### Validated
- **Codex `0.142` → `0.144`.** The continue-eval drift matrix went 36/36
  verbatim message-by-message identical across every source→target pair on live
  codex 0.144.1 (claude 2.1.170, opencode 1.17.3).

## [0.5.1] - Recall opens the volume the ledger recorded

### Fixed
- **`constant recall <handle> chNN` opened the wrong record volume.** It
  reconstructed the conventional `chNN-from-<runtime>.json` path instead of the
  path the ledger actually recorded, so after a reseat, compaction, restore, or
  import — anywhere the physical volume number diverged from the chapter number —
  it surfaced a different chapter's turns under misleading `[chNN·N]` addresses.
  Recall now reads the ledger's `snapshot` (falling back to reconstruction only
  for legacy rows written before that field), exactly as `audit` and
  `latest_snapshot` already do. Read-only throughout — no record was ever at
  risk. Covered by a regression test.

### Validated
- **Codex `0.141` → `0.142`.** The continue-eval drift matrix went 36/36
  verbatim message-by-message identical across every source→target pair on live
  codex 0.142.3 (claude 2.1.170, opencode 1.17.3).

## [0.5.0] - Observability and the handover

New surfaces onto structure Constant already owns, plus a runtime-validation
refresh.

### Added
- **`constant route --json`** — the fork-graph the trail reconstructs, as JSON
  (alias, parent, mode, active, per-node resume command), so external tools read
  a conversation's lineage without scraping the debug view.
- **`constant ps --deep`** — joins each live agent to the trail: which chapter of
  the thread it holds, and a flag when two live agents are double-booked on one
  conversation. Adds `chapter`/`shared_with` to `ps --json`.
- **`constant audit`** — a read-only command reporting, per chapter, what a paged
  render keeps verbatim vs files (recallable), via a pure `render_stats` that
  shares the tail math with the renderer so the two can't drift. Missing or
  corrupt record volumes are surfaced, never silently dropped.
- **`Ctrl-B H` — the handover gesture.** Pastes a sign-out request into the
  hosted agent (bracketed paste + Enter); the departing mind briefs its
  successor — goal, decisions and why, dead-ends, next step, gotchas — and the
  sign-out rides the carried tail (recitation at the recency edge). Input-only:
  the host never parses the child's output.
- **`constant host --yolo`** — spawn the child runtime with its own
  approvals-bypass flag (codex `--dangerously-bypass-approvals-and-sandbox`,
  claude `--dangerously-skip-permissions`), opt-in and never leaked outside the
  hosted session.

### Validated
- **Codex `0.139` → `0.141`, OpenCode `1.14` → `1.17`.** The continue-eval drift
  matrix went 36/36 verbatim message-by-message identical across every
  source→target pair on the live runtimes (codex 0.141, claude 2.1.170,
  opencode 1.17.3).

## [0.4.1] - Compact in place

### Added
- **Compact-in-place.** Pressing the hosted runtime's own switch key (`Ctrl-B`
  then the current runtime) re-lays the live thread in a fresh projection of the
  same runtime, asking `[v]erbatim · [c]ompact` rather than no-opping.

### Fixed
- A `collapsible_match` lint in the explorer surfaced by CI's newer clippy.

## [0.4.0] - v2 genesis (conversation virtual memory)

The doctrine: the CONVERSATION is total and immutable in the record; the CONTEXT
a runtime wakes up to is a compiled VIEW of it. The pager, retrofitted onto
third-party CLIs from outside.

### Added
- **`constant recall`** — read filed turns back from the record by stable address
  (`ch04·12`), verbatim, speaker-labeled, output-capped.
- **The paged renderer** (`--render paged`) — head card + deterministic index +
  verbatim tail. Zero model calls (a table of contents cannot hallucinate);
  `--tail CHARS` overrides the budget.
- **The trail explorer** — `constant trail` in a terminal becomes a place:
  type-to-search → a conversation → its chapters → the filed turns, verbatim.
- **The resume picker** — instant open, names streamed in, true pagination, scope
  as two axes (place × the constant-trail lens).
- **Carry by name** — `carry --session` resolves handles and names; duplicates of
  one conversation auto-pick newest, different conversations get a picker.
- **A traversable cockpit** — `Ctrl-B t` graph gains an ↑↓ cursor; Enter lands in
  the selected chapter's projection; the head shows where you are.
- One design language across every printout; lineage tags (`origin` · `chNN`).

## [0.3.3]

Maintenance release with no functional changes — cut to verify the update
doorbell end to end on a live install.

## [0.3.2] - The doorbell

How an existing install learns an update exists — at every door, the way
the runtimes themselves do it.

### Added
- **Update offer at startup.** When a newer release is known and you're on a
  real terminal, `constant host` (and `resume`) asks `update now? [y/N]`
  before hosting. `y` runs the right updater for how the binary was
  installed — `brew upgrade` for brew, the curl installer for standalone
  binaries, printed instructions for cargo — and relaunches the new
  Constant with the same arguments. Anything else continues as-is.
- **Update notices.** A quiet startup line (`constant v0.3.3 is available —
  brew upgrade …`) read from a local cache, so launch never waits on the
  network; the background version sweep refreshes it at most ~once a day.
  Drift warnings now point at the fix when one exists (`⚠ codex 0.140
  unvalidated · constant v0.3.3 is out — brew upgrade`) instead of only
  warning. `constant doctor` always live-checks and reports
  `constant : 0.3.2 (latest)` or the available upgrade (text and `--json`).
- **Local-first honesty:** the check is one anonymous GitHub release-API
  GET that sends nothing, at most daily (always, on explicit `doctor`);
  `CONSTANT_NO_UPDATE_CHECK=1` disables all of it.

## [0.3.1] - Surviving codex 0.139

The first live verification pass met real codec drift: codex 0.139 changed
how it tracks sessions, and a switch could carry the wrong conversation, or
silently land in an empty target. One night, three rounds of fixes — each
one driven by evidence from a live machine.

### Fixed
- **Codex 0.139 made `/resume` invisible to file-based detection** (it reads
  its registry without touching the resumed session file, and creates files
  lazily). Switch-time detection for codex now reads codex's own sources, in
  order: the **event log** (`logs_2.sqlite` — the only witness to a `/resume`
  that hasn't been talked in yet), then the **thread registry**
  (`state_5.sqlite`), then the file scan. Every candidate is validated: the
  session file must exist, hold a conversation, and match the host directory.
  A `/resume`-away inside codex now carries correctly even if you never typed
  a word in the resumed conversation.
- **The AGENTS.md scaffold can no longer become a conversation's name.**
  0.139 injects project instructions as a plain user message; title
  derivation and harvesting now reject scaffold at both layers.
- **Closing the trail graph no longer blanks an inline-painting child.** The
  view opens on the terminal's alternate screen when the child (codex 0.139,
  claude) paints inline — closing restores the screen pixel-perfect, and
  child output produced while the view was open is replayed, not discarded.
  Full-screen children keep the resize-repaint path.

### Added
- **The carry gate.** A continue-switch with nothing carryable is cancelled
  loudly — the child keeps running — instead of tearing it down into an
  empty target. Uppercase switches (new continuation) always proceed.
- **Version warnings where they matter.** The host checks installed runtime
  versions in the background; an unvalidated runtime shows `⚠` next to its
  name in the status bar with a held notice, instead of `doctor` knowing
  quietly. Validated codex line bumped to **0.139.x** after a live pass.
- **Loud degradation theater.** Failed and empty carries hold a `⚠` notice
  in the bar (was a scroll-away dim line); a "successful" carry of ≤1 turns
  shows `⚠` instead of `✓`.

## [0.3.0] - Names, the control room, and conversations that travel

The identity release: every conversation gets a stable handle, a human title,
and chapters; the host gets a control room (trail graph, switch theater, a
real `:` line); `constant ps` shows every live agent on the machine; and
`pack`/`unpack` carry a whole conversation — record and lineage — across
machines. Underneath, sixteen adversarial integrity tests and a wider CI
matrix (macOS + real opencode) guard all of it.

### Added
- **`constant pack` / `constant unpack` — conversations cross machines.**
  `pack HANDLE` bundles a conversation (its ledger rows, verbatim, plus every
  record volume) into one portable file; `unpack` on another machine writes
  the volumes into the local vault (never overwriting — volumes are
  immutable), appends the rows idempotently with snapshot paths rewritten to
  the local vault and foreign projection paths blanked (a pack carries the
  RECORD; native sessions reprint on arrival), and re-mints the handle only
  if the local registry already gave it to a different conversation. Then
  `constant resume <handle>` wakes the conversation from the record. The
  slogan, completed: the conversation stays constant while the machine
  changes.
- **The cockpit.** The trail graph (`Ctrl-B t`) now acts: `c`/`x`/`o`
  (shift = new fork) switch runtimes straight from the graph, and `r` opens
  the command line over it prefilled with `rename <current name>`.
- **The control room.** `Ctrl-B t` toggles Constant's own full-screen view of
  the conversation: a colored, GitLab-style chapter graph — one dot per
  chapter, rails between them, fork/restore glyphs, relative times, record
  markers, and a "you are here" head. No compositing: the child's output is
  paused while the view is open and the child repaints on exit via a resize
  wiggle. **Switch theater:** after every carry, the receipt is held in the
  status bar for a few seconds (`✓ ch04 → claude · auth bug · carried 14
  turns …`) instead of flashing past. **`:` line quality:** Tab completion
  for verbs and runtimes, `rename ` + Tab prefills the current name for
  editing, and ↑/↓ recall command history.
- **The naming redesign: handles, titles, chapters.** Every conversation now
  has a stable **handle** — one color word + 2-digit tail (`cobalt-37`),
  suggested by `sha256(conversation id)` but DECIDED by the ledger registry
  (a taken handle deterministically extends its tail), so collisions are
  impossible by construction and the shape can never be confused with
  opencode's adjective-noun slugs. On top sits the **title** (the glance
  layer) with strict precedence: an explicit rename — `constant rename` or
  `:rename` inside a hosted session — locks it forever; otherwise a
  runtime-generated title is harvested (opencode's titles, a `/rename` done
  inside Claude Code); otherwise a smart birth-slug (leading filler words
  stripped). Renames re-stamp claude/codex native pickers immediately. And
  carries are now **chapters**: `ch04` everywhere `t04` used to be (events,
  snapshots listing, status bar, record volume filenames), with the native
  picker stamp leading with the human name: `auth bug · ch04 ← codex ·
  cobalt-37`. Handles work as addresses everywhere (`resume cobalt-37` is
  never ambiguous); existing conversations get handles retroactively.
- **`constant ps`** (alias `live`) — every agent CLI process alive on the
  machine right now: runtime, uptime, the session it holds (read from its own
  args), the conversation name when the trail knows it, and its working
  directory. Read-only — one `ps` walk plus best-effort cwd lookup; wrapper
  processes (dtach, `sh -c`, login shells, Constant's own host) are never
  double-counted, and an agent's launcher/native-binary pair dedupes to one
  entry. `--json` for scripts.
- **Integrity test suite.** Sixteen new regression tests covering the
  adversarial surface: hostile session ids cannot escape the record vault
  (path traversal), embedded ANSI/control bytes never reach the terminal,
  secrets are verified redacted in BOTH the projection and the record, the
  vault is owner-only, corrupted ledger lines are tolerated, a blocked record
  warns but never blocks a carry, codex discovery picks the right cwd over the
  newest file, ambiguous ids across stores are refused, symlinked reuse
  targets pointing at the source are refused, codex torn-tail tolerance,
  gemini loader shape mapping, opencode export-trailer parsing, and IR
  forward-compatibility with unknown future fields. (Plus a hardening the
  tests forced: record-vault directory components now allow only
  `[A-Za-z0-9_-]`.)
- **CI matrix.** Tests now run on macOS as well as Linux, and a dedicated CI
  job installs the real opencode binary so the import→export round trip (and
  upstream drift) is exercised on every push.

## [0.2.0] - The record, the third runtime, and the hardened carry

One release, three layers: a bank-grade hardening pass over every write,
identity decision, and failure path in the carry pipeline; the record (per-hop
neutral snapshots that make native sessions reprintable projections); and two
new runtimes — OpenCode in full, Gemini as a carry source.

### Fixed
- **Atomic projection writes.** Both codec writers now materialize into a tmp
  sibling, fsync, and rename into place — a crash or full disk mid-switch can no
  longer destroy the projection holding the conversation's newest turns. A
  failed write provably leaves the previous projection intact (regression-tested).
- **Spawn-time fence restored.** Carry-seed detection is scoped to sessions
  touched at/after the hosted child was spawned (plus cwd), so an old session in
  the same directory — or a concurrent codex/claude running there — can no
  longer be adopted as the seed on a first switch.
- **Declared session identity.** Fresh claude children are launched with a
  minted `--session-id`, and every resumed child's id is tracked — source
  resolution now prefers the session the harness positively KNOWS the child
  owns over filesystem inference. Session-id lookups resolve newest-file-wins,
  so stale duplicate rollouts are never carried.
- **Codex registry writes are real errors.** The two divergent sqlite upserts
  merged into one; a failed `threads` upsert now fails the carry (with fresh
  fallback) instead of silently producing a session `codex resume` can't find.
- **Switch failures degrade instead of dying.** A target that can't launch
  falls back: target resumed → target fresh → previous runtime. A child that
  exits within 2s of a spawn (rejected resume, missing binary) is detected and
  relaunched fresh once, with the carry preserved in the trail.
- **Torn-tail tolerance.** A half-written final transcript line (child killed
  mid-flush) no longer voids the whole carry; mid-file corruption still fails
  loudly. SIGTERM grace extended to 1s so large flushes finish.
- **Redaction invariant enforced on the carry path.** `sanitize` now drops
  nested `block.data` payloads and per-message metadata (previously only the IR
  export did), and the redactor set gains AWS access keys, PEM private-key
  blocks, and bare JWTs.
- **Bracketed-paste guard.** Pasted content containing the raw prefix byte can
  no longer trigger a phantom runtime switch mid-paste.
- **Ledger hardening.** Trail writes surface their failures (a silent miss can
  fork a conversation on re-host); recorded cwds are canonicalized and compared
  symlink-tolerantly; the ledger-reconciliation core is now pure and unit-tested
  (ping-pong stable pair, sibling isolation, moved-path identity).
- Store walkers no longer follow symlinks (a cycle can't hang a switch);
  `has_conversation` parses lines instead of substring-matching (embedded
  AGENTS.md text can't make an empty session look conversational); synthetic
  claude records carry the source conversation's real model name; the debug log
  moved to a per-process temp path.

### Added
- **Third runtime, doubled: OpenCode (full) + Gemini (carry source).**
  - **OpenCode** is a complete runtime: host it (`constant host opencode`),
    switch to it live (prefix `o`/`O`), carry into it (`--to opencode`), out
    of it (`ses_…` ids resolve automatically via `opencode export`), resume it
    (`opencode -s <id>`), list it (`sessions`, with db-backed titles). The
    writer goes through opencode's own supported door — export-shaped JSON +
    `opencode import`, which validates, preserves our session ids, and
    upserts on refresh (the stable pair works natively). Tool history maps
    both ways, so `--with-tools` works on day one. Covered by a real
    import→export round-trip test (skips when the binary is absent).
  - **Gemini** is a carry source: existing gemini conversations (sessions,
    thoughts, tool calls) load, list, and carry into codex/claude/opencode.
    Carrying INTO gemini lands after one live landing-pad verification —
    in a scratch directory only: gemini 0.40's storage migration can DELETE
    legacy-format chats (it did; see docs).
  - Internals: a neutral-IR codec per runtime (hub-and-spoke — no pairwise
    translators), a pure-Rust SHA-256 for gemini's `projectHash = sha256(cwd)`
    discovery evidence, and read-only sqlite discovery for opencode.
- **Persistent status bar.** A tmux-style bar lives on the terminal's bottom
  row while hosting: active runtime (`+tools` when carrying tool history),
  trail position and conversation slug, and the prefix keys. Constant stays a
  pass-through proxy — the child PTY is simply told the terminal is one row
  shorter, a scroll region protects the bar row from inline scrolling, and the
  bar repaints only when the child has been idle for a beat (no escape
  injection mid-paint). Auto-disables on tiny terminals; `--no-bar` (on `host`
  and `resume`) turns it off.
- **`--with-tools` carry (experimental).** Opt-in on `carry`, `host`, and
  `resume`: tool calls and results are carried across the runtime boundary
  instead of dropped. Every string anywhere in their JSON payloads goes through
  the full redactor set, oversized tool outputs are capped (a file dump must
  not ride into the target's context window), and reasoning stays dropped
  (model-internal, never carried). Tool records written into claude sessions
  carry the strict resume schema (`entrypoint`/`requestId`). Record volumes
  written from a with-tools carry hold the (redacted, capped) tools too, and
  `restore` reprints whatever the record holds. The receipt distinguishes
  `kept N tool events` from `dropped N tool events`.
- **`constant resume [QUERY]`** — re-host a conversation straight from the
  trail: picks its latest projection and opens it live in the harness with the
  session identity declared from birth (no filesystem detection). No QUERY
  resumes the newest conversation in the current directory; QUERY matches the
  slug or conversation id (`--in codex|claude` picks a side, `--list` shows
  candidates, `--all` widens scope). If every live projection has been
  deleted, resume reprints one from the conversation's latest record volume
  first. Without a TTY it prints the native resume command instead, so it
  stays scriptable.
- **The record: per-hop IR snapshots.** Every carry now writes the distilled
  conversation to `~/.constant/snapshots/<conversation>/tNN-from-<runtime>.json`
  (atomic, owner-only, post-redaction) BEFORE materializing the native copy,
  and the trail row references its volume. The IR becomes the durable record;
  native sessions become reprintable projections of it — crash recovery and
  format-drift immunity in one move. A failed record write never blocks a
  switch, but is always announced.
- **`constant snapshots [--all]`** — list the record volumes per conversation
  (from the ledger, with missing files marked).
- **`constant restore SNAPSHOT [--to codex|claude] [--json]`** — reprint a
  fresh native session from any record volume (always mints; never overwrites
  anything, least of all the record). Defaults to the runtime the record came
  from; the restore is logged to the trail so lineage stays joined.
- **Carry receipt.** Every switch and headless carry reports what the
  distillation did: `carried N turns · dropped M tool events · K redactions` —
  in the host trail line, `carry` output, and `--json` (`receipt`).

### Changed
- A switch now loads + distills the source transcript once (previously twice),
  and format detection reads one line instead of the whole file — switch latency
  on long conversations roughly halved.
- `d` is labeled honestly as quit (the hosted CLI exits with it); `detach`
  remains accepted in the command line.

## [0.1.4] - Source overwrite guard hardening

### Fixed
- Move the donor-protection invariant into the core alembic layer: a carry now
  refuses to materialize over the source session even if a future caller or
  corrupted trail passes the donor path as the reuse target.

## [0.1.3] - Orientation and explicit continuations

### Added
- Add `constant status` as the quick orientation command for runtime readiness,
  current trail state, and latest sessions.
- Change `constant trail` to show current projections by default, with
  `constant trail --events` preserving the raw append-only switch ledger.
- Add explicit new-continuation routing (`--new` and hosted uppercase switch
  shortcuts) so users can intentionally branch instead of refreshing an existing
  projection.

### Fixed
- Keep `status` cheap by reading only the newest transcript title per runtime.
- Hide deleted projection files from the current trail view while keeping their
  historical events visible under `--events`.

## [0.1.2] - Homebrew tap readiness

### Fixed
- Align the crate version with the release tag so `constant --version` matches
  the artifact version Homebrew installs.

### Added
- Prepare direct-repository Homebrew tap support via `Formula/constant.rb`.

## [0.1.0] - Genesis

The first release line: one conversation, any agent runtime. Host an agent CLI
inside a Constant PTY or use the headless CLI, carrying the thread via the
`alembic` cartridge (distill -> target's native session -> native resume).

### Added
- **Live runtime switch** - host `codex` or `claude` in a Constant PTY and switch
  between them with a tmux-style prefix (`Ctrl-B` then `c`/`x`), carrying the
  conversation. Prefix is recognized in both legacy and Kitty keyboard encodings.
- **Headless `carry`** - carry a conversation without opening a hosted terminal:
  `constant carry --from codex --to claude`, or target an explicit
  `--session <path-or-id>`. Prints the native resume command; `--dry-run` previews
  without writing, and `--json` gives machine-readable output. `distill` remains
  as an alias.
- **Session discovery** - `constant sessions [--from codex|claude] [--all]
  [--titles] [--json]` lists carryable sessions. The default scope is the current
  directory; `--titles` reads transcripts only when requested.
- **Neutral IR export** - `constant export --from codex --out FILE` or
  `constant export --session <path-or-id>` writes the distilled, redacted neutral
  conversation model. Without `--out`, it prints JSON to stdout; it refuses to
  overwrite the source session.
- **Environment preflight** - `constant doctor [--json]` reports runtime CLI
  versions, session-store presence, Codex SQLite presence, and the validated
  codec version lines.
- **`alembic` cartridge** - distills the active session to the pure conversation
  (scaffold stripped, secrets redacted, tool/reasoning dropped), transcodes it
  into the target runtime's native format, and resumes it natively.
- **Trail** - every Constant projection is named `constant·tNN·from-<src>·<slug>`
  and stamped into the runtime's native resume picker (codex `title`, claude
  `custom-title`). `constant trail [--all]` prints the lineage from
  `~/.constant/trail.jsonl`; lineage and numbering survive re-hosts.
- **`constant --version`**.

### Safety
- **Originals are never overwritten (F1).** Live host switches and headless
  carries both mint and ping-pong Constant-owned projection sessions; the user's
  original codex/claude sessions are read as the seed but never written. A
  codex->claude->codex round trip leaves the untouched original plus two stable
  projections - no proliferation.
- **Read-only inspection modes** - `doctor`, `sessions`, `sessions --titles`,
  `carry --dry-run`, and stdout `export` do not write runtime homes. `export
  --out` writes only the requested file, and guards against clobbering the source
  session.
- **Secret redaction** of emails / `sk-` / `gh*_` / `xox*` / `key=value` from any
  carried text, compiled once.
- **Graceful child teardown** - `SIGTERM` (flush/cleanup) before `SIGKILL`.
- **Codec drift guard** - per-runtime round-trip tests fail loudly if a CLI's
  session format changes under us.

### Supported CLI versions
Validated against **codex 0.137.x** and **claude 2.1.x**. Session formats are
undocumented and can change between releases; the round-trip tests are the early
warning, and the carry falls back to a fresh session if distillation fails.

### Known limitations
- A long conversation may exceed a smaller runtime's context window on carry
  (the carry is the full thread; summarization-to-fit is not yet implemented).
- A single event loop hosts one child at a time (S3); compacted-codex summaries
  are not carried (L3). Both are documented trade-offs for this release.
- A `/resume` to a *different* conversation inside the hosted child is not
  auto-followed on the next switch — it's indistinguishable from an unrelated
  same-directory session, so Constant keeps carrying the tracked pair rather than
  risk hijacking the carry with someone else's session.
