# Constant — Bedrock Foundation Audit (`AUDIT.md`)

> Single living adversarial ledger for `constant` (`v0.16.0`, audited from `v0.15.1` @ `64ebfd5` through Bedrock Fix Mode + Cold-Eyes Verification).
> Standard: **bank logic** — ranked by `silence × load` (`silent-wrong` > `corrupting` > `crashing` > `degrading`).
> Every closed finding is backed by an isolated sandbox repro under `audit/repros/F-NNN.sh` (`bash audit/repros/run_all.sh` -> `confirmed_cracks=0 held_or_fixed=20 total=20`) and/or deterministic Cargo regression tests (`cargo test --all` -> `244/244 PASS`).

---

## Health board

| Subsystem | Grade | Basis (Logged Attacks & Survivals) |
|---|---|---|
| Vault & Snapshots (`alembic/mod.rs`, `trail.rs`, `purge.rs`) | `solid` | Survived `F-004` (7/7 secret classes + `metadata.title`/`extra` + JSON keys redacted), `F-006` (`ephemeral_snapshot` keeps canonical Dry Master untouched on `replay --turn K`), `F-007` (`unpack` rejects unmapped snapshots & traversal handles), `F-009` (`distill_dry` preserves `source_sha256` + streaming SHA-256), `F-011a` (PID+seq atomic temp files + parent-dir `fsync`), `F-012` (torn-line `\n` repair, locked `import_rows`, read-only `purge --dry-run`). |
| SQLite FTS5 Index (`index.rs`) | `solid` | Survived `F-009` (latest-chapter-only FTS5 indexing + read-only search when engrams unchanged), `F-010` (`IndexLock`, `busy_timeout=10000` before `WAL`, zero unlink on `SQLITE_BUSY`), `F-012b` (`secure_delete=ON` + `VACUUM` + verified `wal_checkpoint(TRUNCATE)` `busy==0`), `F-017b` (`safe_dir_component` handle lookup). |
| Secret Redaction (`alembic/mod.rs`) | `solid` | Survived `F-004` (all 7 secret classes + `metadata.title`/`metadata.extra` + structured JSON object keys + `redis://:pass@host` + escaped quoted JSON values) while preserving non-secret telemetry counters (`max_tokens`, `input_tokens`, `token: String`). |
| Autonomic Hooks & Vows (`hook.rs`, `runs.rs`) | `solid` | Survived `F-002` (global protections immune to repo `allow_paths`, wildcard/self-disarm blocked including tilde/`$HOME`/quoted tokens/`vow set|clear`/`init --uninstall`/`.CONSTANT.JSON`), `F-005` (directory prefixes, pipe `|`/`|&`, `sh -c`, `git -C`, `cp -t`, attached `>`, nested python quotes, POSIX symlink+`..` resolution), `F-009` (ephemeral in-memory `Stop` scar harvest), `F-011b` (`HookFileLock` across `unlocks`, `vows`, `tamper`, `sess-*`), `F-020` (status-anchored 429, exit-code stderr, exact verifier tokens, payload-hash oscillation). |
| Engrams & Pluto Chips (`engram.rs`, `chip.rs`) | `solid` | Survived `F-001` (repo-contained regular-file dep validation blocking abs/symlink/`/dev/zero` oracles; repo `.constant/chip.json` auto-whispers require exact in-repo `GoodLaw` SHA-256 match + control-char stripping — documented residual: shares the repo's `CLAUDE.md`/`AGENTS.md` trust boundary once cloned), `F-015` (verifier-only scars, path-scrubbed summaries, `Overruled` scars never resurrected). |
| MCP Server (`mcp.rs`) | `solid` | Survived `F-003` (`resolve_mcp_repo_root` rejects non-git external dirs like `/etc`/`/dev`; `resolve_confined_mcp_path` enforces regular-file + 2 MiB `rules_file` cap + macOS `/private/var` ancestor canonicalization; `constant_vow` blocks `clear` and weakening `set`; `serve` uses UTF-8-safe bounded `read_until`), `F-018a` (`constant_dream(mode="verify_engrams")` implemented), `F-014b` (`Severed` receipt `tools = 0`). |
| Runtime Init & Config Wiring (`init.rs`, `integration.rs`) | `solid` | Survived `F-013` (`edit_codex_toml` honors inline `#` comments, spaced `[ features ]`, `[1, 2]` arrays, and quote-safe triple-quoted strings; `strip_jsonc` handles OpenCode JSONC; Codex `exec_command|shell|shell_command` & Agy `create_file|delete_file` matchers; `integration.rs` aligned to `~/.gemini/config/mcp_config.json`). |
| Codecs & Rendering (`formats/*.rs`, `render.rs`, `adapters/mod.rs`) | `solid` | Survived `F-014` (Codex exit-code/panic error detection; Severed preserves live pre-tail errors without resurrecting resolved ones), `F-016` (first-class `carry --to antigravity` / `relay antigravity` + 140 KB budgeted prompt compiler + `opencode --agent plan` readonly), `F-017a` (Turn-K tool retention), `F-019a` (Unicode-safe `match_snippet`), `F-024` (collision-safe Claude `tool_use.id`, Antigravity empty-output/parallel pairing, Gemini `$rewindTo` guard, CJK char-count cap, newest dead-store read preserved). |
| Multi-Mind Ask, Worktrees & Replay (`ask.rs`, `replay.rs`, `runs.rs`) | `solid` | Survived `F-006` (non-corrupting `replay`), `F-008` (symlink & case-insensitive `.git` blocked in `--ablate-file`), `F-017c` (`--pin-commit` forces isolated worktree even for 1 target), `F-019c` (`process_group(0)` + background stdin + post-exit grandchild kill across `ask`, `plugin`, `acp`), `F-021` (Gemini/OpenAI/Codex cached token accounting + OpenCode post-run re-export + Claude anon dedup), `F-022` (`CONSTANT_HOOK_DEPTH=1` propagated + `git apply` error checks). |
| Thymic Dream Gate (`dream.rs`) | `solid` | Survived `F-018` (MCP `verify_engrams`, CommonMark-accurate fenced code blocks + preamble preservation, pass-rate grading immune to early `max_runs` cutoff). |
| Interactive PTY / TUI (`host.rs`, `explorer.rs`, `picker.rs`) | `untested` | Demoted surface (4,815 LOC, 0 live PTY integration tests). Fixed `F-023` (`Ev::Pty`/`Ev::PtyClosed` generation tags + 80ms `esc_since` bare-`Esc` flush during active streaming) in code, but remains honestly `untested` end-to-end under a real PTY. |

---

## Open findings

```text
F-025-residual  [accepted-debt]  [degrading]
  Where:   src/{host,explorer,picker,live,tui}.rs; src/adapters/plugin.rs:132
  Claim:   Lean cognition kernel with high test-to-LOC coverage
  Reality: `integration.rs` Agy path drift and `README.md`/`SKILL.md` `verify_engrams` doc drift are fixed, and `MAP.md` was refreshed. The optional legacy PTY/TUI host stack (4,815 LOC across 5 modules) intentionally remains intact per Invariant #10 but still carries 0 live PTY integration tests (and `plugin::read_session` remains reserved for future plugin pull-reads).
  Blast:   Compile weight & maintenance surface only (zero runtime correctness impact on agentic surfaces).
```

---

## Closed findings

```text
F-001  [fixed 2026-12-09]  [corrupting]  proven by: bash audit/repros/F-001.sh + engram::tests::normalize_rel_path_blocks_escaping_symlinks
  Fix:   Added strict repo-contained regular-file validation (`resolve_contained_dep_path`, <= 16 MiB) blocking abs paths, `..`, escaping symlinks, and `/dev/zero`; `chip inspect` fails closed when `digest_valid == false`; auto-discovered `.constant/chip.json` whispers require non-empty in-repo deps AND exact `LawStatus::GoodLaw` SHA-256 match with control-char stripping (documented trust assumption: shares the repository's `CLAUDE.md`/`AGENTS.md` trust boundary once cloned).

F-002  [fixed 2026-12-09]  [corrupting]  proven by: bash audit/repros/F-002.sh + hook::tests::shell_parser_and_self_disarm_catch_hardened_bypasses
  Fix:   Separated human global protection flags (`global_protect_tests`, `global_protect_paths`, `global_allow_paths`) from repo `.constant.json` overlays; rejected broad wildcard `allow_paths`; sanitized `rival_hint`; blocked self-disarm across `.constant.json` (case-insensitive), `~/.constant/*` (with `~`/`$HOME` expansion), quoted tokens, `constant policy|unlock|vow clear|vow set|init --uninstall`, and `sh -c`; ensured `doom_loop_breaker: false` never disables Vow `edits_used` / `unanchored_edits`.

F-003  [fixed 2026-12-09]  [corrupting]  proven by: bash audit/repros/F-003.sh + mcp::tests::mcp_rejects_non_git_external_repo_and_oversized_utf8_lines
  Fix:   Added `resolve_mcp_repo_root` (rejecting non-git external dirs like `/etc` and `/dev`) and `resolve_confined_mcp_path` (regular-file check, 2 MiB `rules_file` cap, macOS `/private/var` deepest-ancestor canonicalization, secret redaction); blocked Vow `clear` and active-Vow `set` weakening over MCP; fixed `engram::normalize_rel_path` symlink escape; replaced `read_line` with UTF-8-safe bounded `read_until` in `mcp::serve`; corrected `constant_ask` / `constant_engrams` MCP annotations.

F-004  [fixed 2026-12-09]  [silent-wrong]  proven by: bash audit/repros/F-004.sh + alembic::tests::redact_handles_json_keys_redis_password_and_preserves_token_counters
  Fix:   Redacted `metadata.title` and `metadata.extra` in `sanitize_with_cap`; upgraded `redact_value` to redact credential-named JSON object keys directly; expanded `REDACTORS` + `QUOTED_SECRET_KV_{DQ,SQ}_RE` + `GENERIC_SECRET_KV_RE` for underscore env vars (`AWS_SECRET_ACCESS_KEY=`, `GITHUB_TOKEN=`), vendor prefixes (`github_pat_`, `sk_live_`, `AIza...`, `hf_`, `npm_`, `pypi_`, `xox*`, `ASIA...`), DB URLs (including `redis://:pass@127.0.0.1`), and escaped quoted JSON values while excluding non-secret token counters (`max_tokens`, `input_tokens`, `token: String`).

F-005  [fixed 2026-12-09]  [corrupting]  proven by: bash audit/repros/F-005.sh + hook::tests::shell_parser_and_self_disarm_catch_hardened_bypasses
  Fix:   Matched directory prefixes (`tests/`, `spec/`) in `is_default_test_path`; upgraded shell parser for `|`/`|&`, `sh -c`, `git -C`, `cp -t`, `find -delete`, `xargs rm`, attached `word>path`, and nested python/node/ruby quotes; fixed `lexical_normalize` (`../../` & `/..`) and POSIX symlink-before-`..` resolution; hashed protected symlink targets in `runs.rs`; added Codex `exec_command|shell|shell_command` & Agy `create_file|delete_file` matchers; removed `policy`/`unlock`/`vow` from `SKILL.md` `allowed-tools`.

F-006  [fixed 2026-12-09]  [corrupting]  proven by: bash audit/repros/F-006.sh
  Fix:   Added `ephemeral_snapshot: true` on `replay` -> `ask::execute` so truncated counterfactual replay slices never overwrite or mint a new chapter in `~/.constant/snapshots/<conv>/` or `trail.jsonl`.

F-007  [fixed 2026-12-09]  [corrupting]  proven by: bash audit/repros/F-007.sh
  Fix:   Rejected unmapped/out-of-vault `snapshot` paths and hostile/traversal handles during `constant unpack` (`trail::import_rows`), and validated vault containment on `constant pack`.

F-008  [fixed 2026-12-09]  [corrupting]  proven by: bash audit/repros/F-008.sh
  Fix:   Enforced component-by-component symlink-free containment and case-insensitive `.git` rejection on `--ablate-file` inside `EphemeralWorktree`.

F-009  [fixed 2026-12-09]  [degrading]  proven by: bash audit/repros/F-009.sh + live ~/.constant rescue (48 GB -> 580 MB)
  Fix:   Switched `handle_stop` to ephemeral in-memory scar harvesting (0 chapter files minted per turn, bounded at 32 MiB with mtime/size watermark); preserved `prior_meta.source_sha256` in `distill_dry` so `ask`/`record` on handles never mint duplicate chapters; changed `index::sync_index` to index ONLY the latest chapter per conversation (eliminating $O(T^2)$ FTS5 duplication) and skip DB writes on search when engrams are unchanged; switched `sha256::hex_file` to 64 KiB streaming.

F-010  [fixed 2026-12-09]  [corrupting]  proven by: bash audit/repros/F-010.sh
  Fix:   Added cross-process advisory `IndexLock`, set `PRAGMA busy_timeout = 10000` BEFORE `PRAGMA journal_mode = WAL`, and restricted destructive DB recreation strictly to genuine `DatabaseCorrupt`/`NotADatabase` errors (never unlinking live `index.sqlite` on `SQLITE_BUSY`).

F-011  [fixed 2026-12-09]  [corrupting]  proven by: bash audit/repros/F-011.sh
  Fix:   Made `tmp_sibling` unique per PID + atomic counter with parent-dir `fsync`; added exclusive `HookFileLock` across `unlocks`, `vows` (`increment_vow_edits`), `tamper`, and per-session `sess-*` RMW handlers; locked `trail::import_rows`.

F-012  [fixed 2026-12-09]  [corrupting]  proven by: bash audit/repros/F-012.sh
  Fix:   Repaired torn `trail.jsonl` tails before append + `sync_all()`; enabled `PRAGMA secure_delete = ON`, `VACUUM`, and verified `PRAGMA wal_checkpoint(TRUNCATE)` (`busy == 0`) on `purge` while propagating `prune_engrams`/`prune_missing` errors; added read-only `vault_dir_path()` so `purge --dry-run` makes zero disk mutations.

F-013  [fixed 2026-12-09]  [corrupting]  proven by: bash audit/repros/F-013.sh + init::tests::codex_toml_editor_handles_spaced_headers_arrays_and_inline_triple_quotes
  Fix:   Hardened `edit_codex_toml` with inline `#` comment stripping, normalized table headers (`[ features ]`), array-literal rejection (`[1, 2]`), and quote-aware multiline triple-quote tracking; added `strip_jsonc` so OpenCode JSONC configs parse cleanly in `constant init`.

F-014  [fixed 2026-12-09]  [silent-wrong]  proven by: bash audit/repros/F-014.sh
  Fix:   Parsed Codex tool exit codes and anchored panic/traceback signatures in `codex::import_tool_result`; tracked `unresolved_live_errors` before `apply_triage` rewrites so `Severed` and `session_frenzy_metrics` preserve live pre-tail errors while folding resolved errors (`is_error = false`), and reset `receipt.tools = 0` in both CLI and MCP `Severed` paths.

F-015  [fixed 2026-12-09]  [corrupting]  proven by: bash audit/repros/F-015.sh
  Fix:   Restricted scar harvesting to shell/verifier tools (`is_scar_eligible_tool`), cleared `recent_edited_files` on user turns and passing verifiers, scrubbed local repo/home absolute paths from `command_family` and `first_meaningful_error_line`, and preserved `LawStatus::Overruled` in `upsert_engram` so overruled/apoptosed scars never resurrect.

F-016  [fixed 2026-12-09]  [silent-wrong]  proven by: bash audit/repros/F-016.sh + cli::antigravity_dummy_conversation_records_searches_recalls_and_carries
  Fix:   Implemented first-class `constant carry --to antigravity` / `constant relay antigravity` / MCP `constant_carry(to="antigravity")` via budgeted `seed_antigravity_carry` (`AGY_PROMPT_MAX_BYTES = 140_000` preserving Turn 1, verbatim tail, and `=== QUESTION ===`); wired `opencode --agent plan` for `--isolate readonly`; fixed OpenCode export mtime hijacking in `auto_detect_relay_source`.

F-017  [fixed 2026-12-09]  [silent-wrong]  proven by: bash audit/repros/F-017.sh
  Fix:   Retained Turn K's trailing paired tool events in `truncate_to_turn`; matched `safe_dir_component` dir names in `index::collect_disk_volumes`; forced isolated worktree whenever `base_commit.is_some()` (`replay --pin-commit`); skipped `append_refresh` when `--render` is non-`Full`.

F-018  [fixed 2026-12-09]  [silent-wrong]  proven by: bash audit/repros/F-018.sh + dream::tests::inline_triple_backticks_do_not_swallow_following_markdown_headings
  Fix:   Implemented `constant_dream(mode="verify_engrams")` in `src/mcp.rs`; upgraded `parse_markdown_rule_sections` to honor CommonMark code fences and preserve top-level preamble rules; switched `grade_thymic_pair` & `classify_rule_audit` from raw pass counts to pass rates.

F-019  [fixed 2026-12-09]  [crashing]  proven by: bash audit/repros/F-019.sh
  Fix:   Fixed Unicode case-expansion slicing panic in `match_snippet` and UTF-8 safe prefix clipping in `runs.rs`; added `process_group(0)`, background stdin write, and post-exit grandchild `SIGKILL` in `ask::run_captured`, `plugin::run_plugin`, and `acp`; added non-infinite fallback in `trail::mint_handle`.

F-020  [fixed 2026-12-09]  [silent-wrong]  proven by: bash audit/repros/F-020.sh
  Fix:   Anchored HTTP 429 detection so line numbers (`:429:`) never trip quota-cliff; ignored `tool_response.stderr` when exit code is 0; parsed exact verifier executables instead of raw substrings; gated oscillating-edit detection on repeated payload hashes; added `busy_timeout` + fail-closed `codex_history_mode`; excluded Claude `subagents/agent-*.jsonl`.

F-021  [fixed 2026-12-09]  [silent-wrong]  proven by: usage::tests::gemini_and_openai_cached_tokens_do_not_double_count_total + usage::tests::codex_jsonl_extracts_latest_total_without_double_counting_cached
  Fix:   Subtracted cached reads cleanly for Gemini (`cachedContentTokenCount`), OpenAI Chat/Responses (`cached_tokens` / `prompt_tokens_details.cached_tokens` / `input_tokens_details.cached_tokens`), and Codex (`cached_input_tokens`) in one place; re-exported OpenCode session post-run for live usage; deduplicated anonymous Claude summary frames when message-ID records exist.

F-022  [fixed 2026-12-09]  [corrupting]  proven by: cargo test --all (worktree, ACP, and plugin tests)
  Fix:   Propagated `CONSTANT_HOOK_DEPTH=1` into ACP and plugin spawns, checked `git apply` / worktree baseline errors loudly, and enforced process-group teardown across all headless child runners.

F-023  [fixed 2026-12-09]  [degrading]  proven by: code verification in src/host.rs (generation-tagged Ev::Pty/Ev::PtyClosed + 80ms esc_since flush)
  Fix:   Tagged `Ev::Pty` and `Ev::PtyClosed` with monotonic `Session.generation` to drop stale outgoing-child events during runtime switches, and added `esc_since` 80ms bare-`Esc` flush on every event-loop tick even during nonstop PTY streaming.

F-024  [fixed 2026-12-09]  [silent-wrong]  proven by: cargo test --all (146 unit + 97 CLI tests)
  Fix:   Added collision-safe deterministic `_<8hex>` suffixing to `sanitize_claude_tool_id` + array-block encoding; preserved empty-output passing tools and `call_id`-keyed pairing in Antigravity loader; guarded Gemini `$rewindTo` against missing targets and `/`-prefixed user prompts; kept newest dead-store read live in `apply_triage`; fixed CJK char-count tool truncation and `#[serde(default)]` on `CarryReceipt`.

F-025  [closed 2026-12-09]  [degrading]  proven by: src/integration.rs + README.md + skills/constant/SKILL.md
  Fix:   Aligned `integration.rs` Antigravity MCP path with `init.rs` (`~/.gemini/config/mcp_config.json`) and synced docs (`README.md`, `SKILL.md`, `CHANGELOG.md`) with implemented `verify_engrams` and first-class `carry --to antigravity`; tracked residual PTY/TUI footprint cleanly as `F-025-residual`.
```

---

## Load-bearing map

### Persistent State & Locking Boundaries (Hardened in `v0.16.0`)
- **`~/.constant/snapshots/<safe_conv_id>/chNN-from-<rt>.json`**: Canonical Dry Master vault — PID+seq atomic `tmp_sibling` + `fsync` + parent-dir `fsync`; `distill_dry` preserves `source_sha256`; `replay` uses `ephemeral_snapshot: true`.
- **`~/.constant/trail.jsonl` + `.trail.lock`**: Append-only lineage ledger — exclusive `flock` across appends, rewrites, and `import_rows`; torn-line `\n` self-healing + `sync_all()`.
- **`~/.constant/index.sqlite` (+ `-wal`, `-shm`)**: Derived FTS5 + engram SQLite mirror — cross-process `IndexLock`, `busy_timeout = 10000` before `WAL`, latest-chapter-only FTS5 indexing, read-only search when engrams stamp unchanged, verified `VACUUM` + `wal_checkpoint(TRUNCATE)` on `purge`.
- **`~/.constant/engrams.jsonl` + `.engrams.lock`**: Canonical True-Name engrams — exclusive `flock`, verifier-only scar harvest, `Overruled` never resurrected, repo-contained dep resolution.
- **`~/.constant/hook-state/{sess-*.json,cwd-*.json,unlocks.json,tamper-ledger.jsonl}`, `vows/vow-*.json`, `policy.json`**: Exclusive `HookFileLock` per state file (`unlocks`, `vows`, `tamper`, `sess-<hash16>`), atomic writes, `0700`/`0600` permissions.
- **Untrusted repo inputs (Fenced in `v0.16.0`)**: `<repo>/.constant/chip.json` requires valid SHA-256 digest, non-empty repo-contained regular-file deps, and exact `GoodLaw` SHA-256 match; `<repo>/.constant.json` can never weaken human global protections or inject wildcards.

---

## Run log

- `2026-12-09` · **Full bootstrap audit (Report Mode, `v0.15.1` @ `64ebfd5`)** · baseline `cargo test --all`: 235/235 passing · **new 25 (20 confirmed with sandbox repros `F-001`..`F-020`, 5 suspected `F-021`..`F-025`)** · live `~/.constant/` observed at 48 GB (21 GB FTS5 DB+WAL + 20 GB `quartz-81`).
- `2026-12-09` · **Bedrock Fix Mode + Cold-Eyes Verification (`v0.16.0`)** · Wave 0 freed 47.4 GB live (`48 GB -> 580 MB`); Waves 1–3 fixed `F-001`..`F-025`; independent read-only Cold-Eyes Verifier audited the entire diff and surfaced 20 second-order cracks + Rust 1.100 clippy hazards, all fixed and regression-tested · **verified:** `cargo clippy --all-targets -- -D warnings` (0 warnings), `cargo test --all` (**244/244 PASS** — 146 unit + 97 CLI + 1 lib_api), `bash audit/repros/run_all.sh` (**`confirmed_cracks=0 held_or_fixed=20 total=20`**) · **closed 25, accepted-debt residual 1 (`F-025-residual`)** · **not reached:** live execution against real paid external LLM APIs and live PTY integration testing of demoted `host.rs`.
