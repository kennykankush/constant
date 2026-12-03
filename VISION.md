# Constant Vision

> *"Think of it this way: the agent runtime is the body and the brain, the conversation is the memory. Every agent runtime goes through different environments and training embedded into its subconscious — if I take the same memory and put it into another body, I want to see what the static variables metamorphose into under those different amplifiers and subconscious. `'burger'` to me is food, but if I put the same memory and `'burger'` into someone else, it's his favorite food."*

## The Core Claim

**One unedited memory. Multiple brains. Zero telephone game.**

Coding agents do not only differ by model weights. Each runtime — Claude Code, Codex, OpenCode, ACP agents, local model harnesses — carries its own system prompt, tool grammar, compaction loop, risk posture, and training distribution. When an agent hits a wall, compacts its own history, or prepares to ship a consequential change, asking the same runtime to grade its own homework produces correlated blind spots. Summarizing the thread to paste into another runtime plays telephone: the subtle dead ends, rejected designs, and failing tool outputs vanish before the second brain ever sees them.

Constant keeps the conversation **constant** as an unedited, redacted **Dry Master** record and re-amps that exact record across independent agent runtimes.

## System Twin: Studio Re-Amping

Constant's architecture is modeled on **Studio Re-Amping** (a clean, uncolored DI master track routed through multiple physical guitar amplifiers):

| Studio Re-Amping | Constant |
|---|---|
| Clean DI signal (`Dry Master`) | `~/.constant/snapshots/<conv>/chNN-from-<rt>.json` — full redacted conversation + tool calls/outputs + persisted receipt + source `sha256` + subconscious stamp |
| Physical guitar amplifiers | Built-in native codecs (`codex`, `claude`, `opencode`), ACP agents (`~/.constant/runtimes.json`), and external `constant-adapter-<name>` plugins |
| Recording room / isolation booth | Ephemeral detached `git worktree` per target (`--isolate worktree`) or verified read-only sandbox flags (`--isolate readonly`) |
| A/B take comparison | Parallel multi-mind `constant ask --to a,b,c` and counterfactual corpus `constant replay`, with deterministic zero-LLM divergence reporting |
| Studio tape archive & compliance | Immutable snapshots, deterministic `constant search`/`recall`, portable `pack`/`unpack`, and atomic `constant purge` |

### Five Re-Amping Laws

1. **The Dry Master is never thinner than any projection.** Even a chat-only `carry` seals the full redacted tool traffic, receipt, `source_sha256`, and runtime/git metadata in the record first.
2. **Projections are disposable reprints.** Native sessions in `~/.claude`, `~/.codex`, and OpenCode can be reprinted, forked, or rebuilt from the Dry Master without losing history.
3. **Never let two amplifiers share a live working tree.** Parallel multi-mind consultations and counterfactual replays run read-only or in RAII-guarded ephemeral git worktrees pinned to the live diff or recorded commit.
4. **No silent lossiness and no secret leaks.** Every carry and record recursively redacts secrets across prose and nested tool payloads, strips reasoning traces and runtime scaffold, and declares every kept/dropped/redacted item in a receipt.
5. **Agents are the first-class callers.** Humans can inspect trails interactively (`constant trail`) or switch live in a terminal (`constant host`), but the primary interface is programmatic: `constant mcp` over stdio, `--json` CLI commands, and the reusable Rust library crate (`src/lib.rs`).

## Market Wedge

Adjacent tools leave a sharp structural seam empty:

- **Vendor-locked review plugins** (e.g., `openai/codex-plugin-cc`) inspect `git diff` or a single turn and move strictly one way from one host to one provider. They drop the multi-turn history and dead-end tool outputs where real constraints live.
- **Session provenance tools** (e.g., Entire) record history alongside Git commits, but do not re-amp live conversations into rival runtimes.
- **Agent Client Protocol (ACP)** standardizes editor-to-agent transport, while explicitly leaving cross-agent session portability out of scope.
- **Memory MCPs** summarize conversations into vector snippets — introducing the exact telephone game Constant refuses.

Constant occupies the vendor-neutral layer beneath all of them: **full-context multi-runtime verification (`constant ask`, `constant mcp`) and counterfactual replay (`constant replay`)** across every coding runtime via native codecs, ACP, and external plugins.

## Explicit Non-Goals

Constant will **not** become:

- A multi-agent UI dashboard or kanban board.
- An LLM API proxy, model router, or billing intermediary.
- A claim of native shared memory, hidden provider state, or reasoning-trace transfer.
- A semantic vector-memory database that rewrites conversations into lossy summaries.
