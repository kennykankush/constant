# Billion-Dollar Gold Standards Scour & Theoretical Novelty (`!N`) Blueprint

- **Date:** 2026-12-07
- **Status:** Immortalised (Research Freeze + Pre-Build Plan)
- **Scope / Baseline:** `constant` (`main` above `46d3476`, `v0.15.0` working tree — 230/230 tests passing, 0 clippy warnings)
- **Method & Sources:** Live adversarial `/scour` + 5-Move `/novelty` pass across 2026 coding-agent platforms (GitHub Copilot Memory, Claude Code AutoMemory/AutoDream, Cognition Devin Memory Drive & `AgentMemoryRepo`, Cursor v2.1+, Entire.io, T3 Code, Augment Code / Sourcegraph, ETH Zurich `arXiv:2602.11988`, Khatri et al. `arXiv:2607.27250`, Stanford *CooperBench*).
- **Author / Harness:** Hadi + Antigravity (`agy`)
- **Cross-Link:** Complements and sharpens [2026-12-07-subconscious-cognitive-kernel-and-fiction-totality.md](./2026-12-07-subconscious-cognitive-kernel-and-fiction-totality.md) with empirical competitive falsifications and three surgical `!N` execution moves.

---

## 1. Reality Checks & Falsifications (Breaking Out of the Closed Room)

| Earlier Claim | Verdict | Fetched External Evidence (Dec 2026) | Concrete Implication for Constant |
|---|---|---|---|
| *"Nobody else has code-bound, self-expiring / verified memory or dreaming."* | **WRONG** | **GitHub Copilot Memory** (`github.blog`, `docs.github.com`, `[snippet-only]`) stores repo facts with code file/line citations, verifies citations before use, upvotes/downvotes on contradiction, and auto-expires unreinforced entries (default 90d, 7–180d configurable). **Claude Code AutoMemory + AutoDream** (`code.claude.com`) and **Cognition Devin Memory Drive + Dreaming** (`devin.ai`) already run background LLM consolidation. `[volatile: verify after 2027-03]` | Never pitch "we invented code-cited memory or dreaming." Our actual delta is **zero-LLM `~13ms` `blob_sha256` deterministic Shepardizing**, **0-byte silence at session start**, **cross-harness portability**, and **test-backed Thymic apoptosis** (not LLM prose editing). |
| *"Nobody else decouples sessions or memory from a single harness."* | **OVERSIMPLIFIED** | **T3 Code** (`pingdotgg/t3code`, `ContextHandoffServiceV2`) ships mid-thread Portable Handoffs across Claude Code, Codex, and Antigravity inside its GUI. **Entire** ($60M seed, Thomas Dohmke, `github.com/entireio`) captures multi-agent transcripts into Git shadow branches (`entire/checkpoints/v1`) + `entire-brain`. **Cognition** open-sourced **`AgentMemoryRepo`** (`AgentMemoryRepo/agentmemoryrepo`) for Devin, Claude Code, and Cursor. `[volatile: verify after 2027-03]` | Portability alone is commoditizing in GUIs. Constant wins by staying the **headless local kernel beneath all CLIs and GUIs**, keeping raw Dry Masters strictly private/local (zero Git bloat) while sharing tiny hash-verified scars via Git. |
| *"Nobody else runs empirical A/B falsification of rules/memories + Severed confirmation-bias racing + fail-closed cross-harness Vows."* | **CONFIRMED** | **ETH Zurich (`arXiv:2602.11988`, Feb 2026)** proved auto-generated `AGENTS.md`/`CLAUDE.md` drops pass rate **2–3%** and raises token cost **19–23%**. **Khatri et al. (`arXiv:2607.27250`, mid-2026)** highlighted single-run ablation variance. None of the major platforms run blinded worktree A/B negative selection behind tamper-proof unit tests or deterministic Severed Innie racing (`--compare-severed`). | Double down on **falsifiable cognition**: multi-trial subtractive rule auditing (`KEEP / BLOAT / HARMFUL`) and 1-command `constant rescue` Severed worktree execution. |
| *"Building a clever local kernel automatically makes Constant a billion-dollar revolution."* | **WRONG** | Billion-dollar winners own workflow distribution, **team/org shared repo artifacts**, and verifiable enterprise trust/governance. Solo laptop utilities get ignored or copied unless they cross into **team Git/CI workflows** backed by undeniable empirical receipts. | Turn Pluto Chips into a **Git-tracked Cognitive Lockfile (`.constant/chip.json`)** auto-discovered by hooks on `git pull` + checked in CI in `<50ms` at `$0`. |

---

## 2. Opening Book — Load-Bearing Invariants Learned From Incumbent Failures

1. **Zero invisible prompt pollution or unconsented file mutation:**
   - **Cursor v2.1 (Nov 2025)** intentionally *removed* automatic Memories because hidden local extractions conflicted with repo rules, weren't Git-tracked, and polluted prompts.
   - **Claude Code AutoMemory / AutoDream** faced user backlash (`CLAUDE_CODE_DISABLE_AUTO_MEMORY=1`) over fragmented bloated folders, over-generalized blanket rules, `/compact` races (`#29175`), and AutoDream silently wiping custom user files (`#47959`).
   - **Constant law:** Never silently rewrite human files (`CLAUDE.md`, `AGENTS.md`, or `.constant/chip.json`). Keep local auto-harvested drafts strictly separate from explicitly synced/promoted repo chips.
2. **Git-auditable & team-shareable without raw transcript bloat:**
   - **Entire.io** proved teams want repo-native agent continuity, but stuffing full transcripts and unredacted binary screenshots into Git shadow branches (`entire/checkpoints/v1`) triggers 100MB GitHub blob limits and public-repo privacy leaks (`git fetch refs/entire/checkpoints/*`).
   - **Constant law:** Raw Dry Masters stay strictly local (`~/.constant/snapshots/`, `0o700`); only tiny (~5–20 KB), recursively redacted, SHA-256-signed, `blob_sha256`-anchored scars live in `.constant/chip.json`.
3. **Strict token austerity & silence-by-default:**
   - **ETH Zurich (`arXiv:2602.11988`)** proved front-loaded prose bloat hurts pass rate and burns 19–23% more tokens.
   - **Constant law:** 0 bytes injected at session start; whispers fire strictly on `PreToolUse` when touching a scarred file (`<= 320` chars, session-deduplicated).
4. **Independent execution behind deterministic test oracles (zero debating swarms):**
   - **Stanford *CooperBench* (2026)** proved multi-agent social coordination degrades accuracy compared to focused single-agent execution.
   - **Constant law:** Parallel arms (`--compare-severed`, `rescue`, `dream`) never chat with each other; each runs independently in an isolated git worktree judged by `--protect-tests` + `--verify-cmd`.

---

## 3. Deliberately Killed Gimmicks (Do Not Build)

- **Multi-agent debating / voting committees** — refuted by Stanford *CooperBench* (2026).
- **Silent background rewriting of `CLAUDE.md` / `MEMORY.md` / `.constant/chip.json`** — refuted by Cursor v2.1 deprecation and Claude Code Issue `#47959`.
- **Committing raw Dry Master transcripts into Git refs** — refuted by Entire.io's 100MB blob bloat and public-repo secret/screenshot exposure risks.
- **Building another desktop/web coding agent GUI** — T3 Code, Cursor, and Devin Desktop own the UI brawl; Constant's leverage is staying the headless cognitive kernel beneath all of them.

---

## 4. Locked Implementation Blueprint (3 Surgical `!N` Beams)

Verbatim user direction: *"opk sure go for it thanks immortalise and go for it thanks"*

### Beam 1 (`!N` #1) — The Cognitive Lockfile (`.constant/chip.json` + Auto-Discovery + CI Gate)
- **Files:** [`src/chip.rs`](../src/chip.rs), [`src/engram.rs`](../src/engram.rs), [`src/mcp.rs`](../src/mcp.rs).
- **Contract:**
  - Canonical repo lockfile path: `<repo>/.constant/chip.json` (`REPO_CHIP_REL_PATH`).
  - `constant chip sync [--verified-only] [--out PATH] [--repo PATH] [--json]`: live-Shepardizes repo engrams, exports deterministic sorted redacted `GOOD_LAW`/`DISTINGUISHED` scars into `.constant/chip.json` (strips local paths, computes SHA-256 digest; `--verified-only` restricts strictly to `dream_verified = true` scars).
  - `constant chip check [PATH] [--repo PATH] [--strict] [--prune] [--json]`: `<50ms` `$0` CI gate. Validates SHA-256 digest (hard error on tamper), live-Shepardizes every scar against working tree, exits non-zero if tampered or if `--strict` finds any `OVERRULED` scar; `--prune` explicitly rewrites the chip removing `OVERRULED` ghost-limbs and re-signing SHA-256.
  - **Subconscious auto-discovery in `engram::shepardize_for_path`:** When `<repo>/.constant/chip.json` exists, `PreToolUse` verifies its SHA-256 digest (silently ignoring/rejecting any tampered repo chip so untrusted edits cannot inject prompts), live-Shepardizes matching file scars alongside local `~/.constant/engrams.jsonl`, deduplicates by canonical `(kind, deps, summary)` and `already_whispered`, and respects the exact `<= whisper_budget_chars` budget with zero writes to `.constant/chip.json`.
  - **MCP parity:** Add `sync_chip` and `check_chip` actions to `constant_engrams` (stays within 12 lean tools).

### Beam 2 (`!N` #2) — Multi-Trial Subtractive Rule Linter (`--trials N` + `KEEP` / `BLOAT` / `HARMFUL`)
- **Files:** [`src/dream.rs`](../src/dream.rs), [`src/mcp.rs`](../src/mcp.rs).
- **Contract:**
  - Add `--trials N` (default `1`, recommended `3` to defeat Khatri et al. single-run variance) to `constant dream --audit-rules` and `--verify-engrams`, multiplying runs cleanly under `--max-runs` cap.
  - Extend `CandidateDreamOutcome` with explicit subtractive audit fields: `rule_verdict` (`KEEP` | `BLOAT` | `HARMFUL` | `INCONCLUSIVE`), `pass_rate_delta_pct`, `token_delta_pct`, and `recommended_action` (e.g., `"keep section"`, `"delete section (0% lift, +X% token bloat)"`, `"delete section immediately (regressed pass rate)"`) — **never silently modifying the user's `CLAUDE.md` / `AGENTS.md`**.
  - Surface `--trials 3` in `constant_dream(mode="audit_rules")` CLI hint and schema.

### Beam 3 (`!N` #3) — 1-Command Severed Rescue (`constant rescue`) + Hook Directive
- **Files:** [`src/lib.rs`](../src/lib.rs), [`src/hook.rs`](../src/hook.rs), [`skills/constant/SKILL.md`](../skills/constant/SKILL.md).
- **Contract:**
  - Top-level `constant rescue [--to RT[:MODEL]] [--from RT | --session ID] [--compare-severed] [--verify-cmd CMD] [--no-protect-tests] [--question TEXT] [--apply] [--dry-run] [--json]`.
  - Auto-detects the freshest active session in `cwd` (reusing `relay` discovery), defaults `--to` to the source runtime (or explicit `--to`), defaults to `RenderMode::Severed` (or `--compare-severed` to race full vs. Severed Innie), `--isolate worktree` inside git repos, and `--protect-tests` ON by default.
  - If `--apply` is explicitly supplied and the Severed candidate passed untampered verification with a diff, applies cleanly via `runs::apply_saved_run`; otherwise prints the run ID, diff summary, verification verdict, and exact `constant apply <run-id> --receipt` command.
  - Update `src/hook.rs` doom-loop and Frenzy advisories to include the 1-command `constant rescue` shorthand alongside MCP `constant_ask(..., compare_severed=true)` while keeping `[constant:loop-breaker]` prefix backward-compatible.

---

## 5. Verification Baseline *(Verified 2026-12-07)*

### Build, Lint, & Automated Test Gate (`v0.15.0`)
- **`cargo clippy --all-targets -- -D warnings`:** PASS (**0 warnings, 0 errors**).
- **`cargo test --all`:** PASS (**234 passed, 0 failed, 0 ignored**):
  - `src/lib.rs` unit tests: **137 passed** (added `chip::tests::repo_chip_sync_preserves_teammate_scars_idempotently_and_check_strict_prunes_stale` + `dream::tests::classify_rule_audit_labels_keep_bloat_harmful_and_inconclusive`).
  - `tests/cli.rs` isolated CLI integration tests: **96 passed** (added `v15_cognitive_lockfile_auto_whispers_on_pull_tamper_fails_closed_and_ci_check_prunes` + `v15_multi_trial_subtractive_rule_linter_and_one_command_severed_rescue`).
  - `tests/lib_api.rs`: **1 passed**.
- **`cargo build --release`:** PASS (`constant 0.15.0`, built cleanly in 8.75s).

### Isolated Release Live Smoke & Latency Receipts
- **CI Gate (`constant chip check --strict --json`, 15 runs, full process spawn):** **9.45 ms p50** / **10.41 ms p95**, **$0** token spend.
- **Zero-Graft Teammate Auto-Discovery (`PreToolUse` on fresh empty `HOME` reading `.constant/chip.json`, 15 runs):** **21.74 ms p50** / **22.66 ms p95**, emitted `[constant:scar src/billing.rs] Verify HMAC on raw bytes before JSON parse`; **0 bytes** on repeat touch, unscarred files, or tampered `.constant/chip.json` (fail-closed).
- **Lockfile footprint:** **921 bytes** for 1 scar (tiny diffable JSON in Git; raw Dry Master transcripts remain strictly local in `~/.constant/snapshots/`).
- **Non-destructive subtractive linter:** Verified `constant dream --audit-rules CLAUDE.md --trials 2` emits `KEEP` / `BLOAT` / `HARMFUL` verdicts across `2 × 4 = 8` isolated-worktree runs while leaving `CLAUDE.md` 100% byte-identical on disk.
- **1-command Severed Rescue:** Verified `constant rescue --verify-cmd ... --apply --json` auto-detects active `cwd` session, strips poisoned rationalizations via `RenderMode::Severed`, passes tamper-guarded worktree verification, and applies the winning diff cleanly.

### Modified Files
- [`src/chip.rs`](../src/chip.rs), [`src/engram.rs`](../src/engram.rs), [`src/dream.rs`](../src/dream.rs), [`src/runs.rs`](../src/runs.rs), [`src/lib.rs`](../src/lib.rs), [`src/hook.rs`](../src/hook.rs), [`src/mcp.rs`](../src/mcp.rs), [`tests/cli.rs`](../tests/cli.rs)
- Docs synced: [`README.md`](../README.md), [`CHANGELOG.md`](../CHANGELOG.md), [`AGENTS.md`](../AGENTS.md), [`skills/constant/SKILL.md`](../skills/constant/SKILL.md)
