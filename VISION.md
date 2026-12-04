# Constant Vision

> *"Think of it this way: the agent runtime is the body and the brain, the conversation is the memory. Every agent runtime goes through different environments and training embedded into its subconscious — if I take the same memory and put it into another body, I want to see what the static variables metamorphose into under those different amplifiers and subconscious. `'burger'` to me is food, but if I put the same memory and `'burger'` into someone else, it's his favorite food."*

## The Main Mantra

**Git for Agent Cognition.**
*One unedited Dry Master. Rewind, triage, and re-amp across every coding harness.*

Git gave developers version control, branching, time-travel, diffs, and bisect for **source code**. Coding agents need the exact same deterministic substrate for **cognition** — the multi-turn constraints, rejected paths, and failing tool traces that explain why code looks the way it does.

Coding agents do not only differ by model weights. Each harness — Codex, Claude Code, OpenCode, Antigravity (`agy`), ACP agents, local model harnesses — carries its own system prompt, tool grammar, compaction loop, risk posture, and training distribution. When an agent hits a wall, falls off the compaction cliff, hallucinates at Turn 7, or prepares to ship a consequential change, asking the same harness to grade its own homework produces correlated blind spots. Summarizing the thread to paste into another harness plays telephone; dumping 200k tokens of benign tool logs raw rots attention.

Constant keeps the conversation **constant** as an immutable, redacted **Dry Master** record, projects it deterministically (`--render triage`), lets you time-travel before bad turns (`constant rewind`), and re-amps that exact cognition across independent harnesses and models with objective verification (`--verify-cmd`).

## The Git Analogy (Category) & Studio Re-Amping (Mechanism)

| Git (for code) | Constant (for agent cognition) |
|---|---|
| `git commit` | `constant record` — immutable, redacted, SHA-256 **Dry Master** snapshot (`constant/v2`) |
| `git checkout -b` / `reset` | `constant rewind --turn K` / `--until-turn K` — time-travel before a hallucination or compaction cliff and fork fresh |
| `git grep` / `git show` | `constant search` + `constant recall` — deterministic zero-LLM lookup of turns and failing tool traces by `chNN·turn` |
| `git worktree` / A/B diff | `constant ask --to claude:sonnet,codex:o3,antigravity --isolate worktree --verify-cmd ...` — parallel minds, isolated diffs, objective pass/fail |
| `git bisect` / regression bench | `constant replay --corpus ... --pin-commit --verify-cmd ...` — counterfactual `Model × Harness` replay against recorded commits |
| Sparse checkout / clean view | `--render triage` — pins root goal + constraint turns, rescues earlier tool failures, collapses bulky passing logs behind recall pointers |

Underneath the Git workflow, Constant's cross-harness signal path is modeled on **Studio Re-Amping** (a clean, uncolored DI master track routed through multiple physical guitar amplifiers):

| Studio Re-Amping | Constant |
|---|---|
| Clean DI signal (`Dry Master`) | `~/.constant/snapshots/<conv>/chNN-from-<rt>.json` — full redacted conversation + tool calls/outputs + persisted receipt + source `sha256` + subconscious stamp |
| Physical guitar amplifiers | Built-in native codecs (`codex`, `claude`, `opencode`, `antigravity`/`agy`, read-only legacy `gemini`), ACP agents (`~/.constant/runtimes.json`), and external `constant-adapter-<name>` plugins |
| Recording room / isolation booth | Ephemeral detached `git worktree` per target (`--isolate worktree`) or verified read-only sandbox flags (`--isolate readonly`) |
| A/B take comparison & meter | Parallel multi-mind `constant ask --to a:m1,b:m2`, counterfactual corpus `constant replay`, deterministic divergence reporting, and objective `--verify-cmd` scoring |
| Studio tape archive & compliance | Immutable snapshots, deterministic `constant search`/`recall`, portable `pack`/`unpack`, and atomic `constant purge` |

### Five Re-Amping Laws

1. **The Dry Master is never thinner than any projection.** Even a chat-only `carry`, a `--render triage` projection, or a `constant rewind --turn K` fork seals the full redacted tool traffic, receipt, `source_sha256`, and runtime/git metadata in the record first.
2. **Projections are disposable reprints.** Native sessions in `~/.claude`, `~/.codex`, and OpenCode can be reprinted, triaged, rewound, or rebuilt from the Dry Master without losing history.
3. **Never let two amplifiers share a live working tree.** Parallel multi-mind consultations and counterfactual replays run read-only or in RAII-guarded ephemeral git worktrees pinned to the live diff or recorded commit.
4. **No silent lossiness and no secret leaks.** Every carry, rewind, and record recursively redacts secrets across prose and nested tool payloads, strips reasoning traces and runtime scaffold, and declares every kept/dropped/pinned/triaged/redacted item in a receipt.
5. **Agents are the first-class callers.** Humans can inspect trails interactively (`constant trail`) or switch live in a terminal (`constant host`), but the primary interface is programmatic: `constant mcp` over stdio, `--json` CLI commands, and the reusable Rust library crate (`src/lib.rs`).

## Market Wedge

Adjacent tools leave a sharp structural seam empty:

- **Vendor-locked review plugins** (e.g., `openai/codex-plugin-cc`) inspect `git diff` or a single turn and move strictly one way from one host to one provider. They drop the multi-turn history and dead-end tool outputs where real constraints live.
- **Session provenance tools** (e.g., Entire) record history alongside Git commits, but do not triage compaction cliffs, rewind live trajectories into rival harnesses, or run crossed `Model × Harness` replays.
- **Agent Client Protocol (ACP)** standardizes editor-to-agent transport, while explicitly leaving cross-agent session portability out of scope.
- **Memory MCPs** summarize conversations into vector snippets — introducing the exact telephone game and compaction cliff Constant refuses.

Constant occupies the vendor-neutral layer beneath all of them: **Git for Agent Cognition** — lossless flight recorder (`record`/`search`/`recall`), anti-compaction projection (`--render triage`), trajectory time-travel (`rewind`), parallel multi-mind verification (`ask`, `mcp`), and objective `Model × Harness` replay (`replay --verify-cmd`).

## Explicit Non-Goals

Constant will **not** become:

- A multi-agent UI dashboard, kanban board, or autonomous swarm babysitter.
- An LLM API proxy, model router, or billing intermediary.
- A claim of native shared memory, hidden provider state, or reasoning-trace transfer.
- A semantic vector-memory database that rewrites conversations into lossy summaries.
