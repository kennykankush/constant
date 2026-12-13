# Learning integrity and diagnostic transfer in Constant

- **Date** — 2026-12-13
- **Status** — Immortalised pre-build plan and baseline snapshot. The implementation scope is waves 2A through 2D.
- **Scope / baseline** — Constant, main at `91be2cbba8d263cc9aa100186230527587f5de7f` **plus** uncommitted first-wave Rust changes. Line references below use that working tree before wave 2. The installed binary is a separate artifact.
- **Method and sources** — Read-only source review, six local synthetic histories in disposable stores, four primary research sources and the preceding [Burger Experiment freeze](2026-12-13-burger-experiment-and-conditional-agent-memory.md). This supersedes its proposed sequencing in section 9. Establish the value of curated diagnostics before automating extraction.
- **Author / runtime** — Hadi and Astra (Codex)

## Mandate and boundary

> ok what is the execution plan now? how do we solve real world agentic cognition in a way what the sciene was pointing towards?

> yep immortaise this and then do me a favor execute this thanks

The standing evaluation constraint is “continue-eval is stale btw”. Build on this checkout and its isolated tests. Preserve the agent-first interface and the [Dry Master invariants](../AGENTS.md). The new work stays local, deterministic and free of paid model calls. No new provider, deployment, model training or website work.

**Can an intelligence acquire the benefit of another intelligence's experience while retaining its ability to independently discover a different truth?**

Observe the episode, recognize the situation, retain competing explanations, specify the check that separates them, establish what the evidence supports, selectively deliver it, and observe what happens next. The Dry Master remains the immutable redacted source. An experimental result and a statement about everyday agent behaviour require different evidence.

## Baseline defect reproduced before editing

Local SHA-256 values for [src/engram.rs](../src/engram.rs) and `target/debug/constant` were `81f2a81bb734cc2a85e7eea06fbd31d746e9f508f773a9ae4f13f7cd22d6c1ca` and `4b24fdb09f52986d011a9163cfe5f10b11b06caca0765140adf3538eef823221`. Each fixture used a fresh home, two source files, and a synthetic IR conversation. The commands below are recorded events. The probe ran Constant's `record`, `engrams list` and `engrams shepardize --path src/retry.rs`.

Every history starts with a reported `cargo test retry` failure at `src/retry.rs:2`. A normal pass reports one test.

| Edit result | Subsequent observation | Baseline emitted a resolution | What the evidence supports |
|---|---|---|---|
| retry.rs updated | `cargo test retry` passes | Yes | A matched sequence. Causation remains open. |
| retry.rs updated | `cargo test parser` passes | Yes | The original check remains unresolved. |
| parser.rs updated | `cargo test parser` passes | Yes | Neither the edit nor the check establishes a retry repair. |
| parser.rs edit failed | `cargo test retry` passes | Yes | There is no confirmed edit. |
| retry.rs updated | `cargo build` succeeds | No | Different check, negative control. |
| retry.rs updated | `cargo test retry` reports zero passed, 95 filtered | Yes | No evidence that the target test ran. |

Five reminders were eligible. Four lacked the minimum evidence of a matched check and successful relevant edit. All five were `dream_verified=false`, yet the prose said “initial edit broke cargo test; verified clean after revision”. This proves a false attribution path and eligibility for reminders. It says nothing about a real agent acting on them.

The [old harvester](../src/engram.rs#L1118) marked every pending failure edited at tool-call time. [Command grouping](../src/engram.rs#L1598) collapsed distinct selectors, and [the resolution path](../src/engram.rs#L1175) accepted a following non-error. The lesson associated current file hashes with past events. A current hash cannot reconstruct historical file contents.

## Scientific basis and limits

[volatile: verify after 2027-03] applies to the agent papers and their scope. Figures come from the authors' studies.

| Source | Finding | Decision for Constant |
|---|---|---|
| [Heald, Lengyel and Wolpert, Nature 2021](https://www.med.upenn.edu/ngg/assets/user-content/documents/journal-club-2022-2023/wolpert-contextual-learning.pdf) | Context inference can affect which motor memory is expressed, created or updated. | Separate a stored episode from the decision to apply it. Biological transfer is an engineering hypothesis. |
| [VibeMemBench, 2026, section 4](https://arxiv.org/html/2609.23570v1) | 11 of 12 solver and retrieval system combinations stayed at or below the matched baseline. | Compare against silence. Score by recipient and environment. |
| [MemUse, 2026](https://arxiv.org/html/2611.01718v1) | Across 8,000 episodes, resolve rates were within 0.4 percentage points of baseline. Much delivered information went unused. | Track selection, delivery opportunity, observed action and outcome independently. |
| [S-Code, December 2026](https://arxiv.org/html/2612.07455v1) | On recurring tasks, gains were 10.6 and 12.0 percentage points under two call budgets. Including the procedure more than doubled completion of the relevant check versus a summary. | Compare a bounded diagnostic with a conclusion before automating lesson extraction. The paper does not establish Constant's efficacy. |

The [first-wave fixture](../tests/EXPERIMENTS.md) used 48 scripted executions. The conclusion moved the two scripts by +25 and −50 percentage points. The diagnostic moved them by +75 and 0. These were programmed controls. The previous offline gate reported 259 passing tests. The uncommitted working tree is necessary to reproduce that baseline.

## Evidence contract and engineering sequence

| Level | Permitted interpretation |
|---|---|
| L0 observation | A particular action or result occurred. |
| L1 association | A failed check, successful relevant edit and matching recheck occurred in order. |
| L2 hypothesis | An explicit explanation, alternative and discriminating check exist. |
| L3 verified relationship | A controlled intervention changes an independently checked outcome. |
| L4 transferable knowledge | Independent held-out work supports reuse within a stated scope. |

**2A — attribution.** Match the verifier, arguments, selector, directory and recorded environment. Pair calls and results by identity. Confirm edits succeeded. Treat zero tests, missing or conflicting results, unrelated changes and ambiguous commands conservatively. Record before/after artifact evidence when observed, and preserve unknowns. Keep pointers into original events. Sequence alone cannot establish cause.

**2B — episodes and context.** Derive episodes from redacted evidence. Track objective and constraints, repository, dependencies and configuration, relevant artifacts, action, failure signature, previous attempts and available checks. Distinguish applicable, dormant, uncertain, contradicted and withdrawn evidence. Preserve the first wave's permanent vetoes and exact restoration rules. Identical files can serve different goals.

**2C — curated diagnostics.** Each case needs competing explanations, applicability, exceptions, a distinguishing check and a separately graded outcome. A memory cannot authorize a command. Use historical engineering changes to build small, inspectable contrasting cases, with hidden expected decisions separated from recipient inputs.

| Case | Historical lead | Question to transfer |
|---|---|---|
| Storage growth | `af733bc` | Does growth reflect new conversations or duplicated chapters? |
| Claude discovery latency | `dafbda6` | Is the cost discovery, sidecars or metadata enrichment? |
| Repeated anchor alerts | `9ae7a4c` | Did the mutation count actually advance? |
| Monorepo verification | `9ae7a4c` | Which package and command were actually checked? |
| Stale recall | First-wave freshness test | Is the requested state historical or current? The original session had 298 turns and the sealed chapter 240. |
| Incorrect attribution | Six histories above | Did the original check run after a relevant, successful change? |

The retry-ownership example remains the calibration case. An old fix removes a retry loop. The transferable question is which layer owns attempts today. Test the original context, a reversed context, restoration and insufficient evidence. Preserve an irrelevant-edit control and a withdrawal control.

**2D — intervention observation.** Start with opt-in local observation that adds no advice. Separate candidate, selection, dispatch or queue, opportunity before the next decision, matching observable behaviour and independent outcome. Keep unknowns explicit. [Antigravity queues reminders](../src/hook.rs#L1623), and [consultations suppress recursive hooks](../src/hook.rs#L995). Emission, receipt, model use and causal benefit must not be conflated. Preserve redaction, repository scope, atomic persistence, deduplication, purge and ordinary hook behaviour when disabled.

## Conditional later work

- **3A** — A separately budgeted live feasibility pilot would use Claude and Codex, three conditions (silence, old conclusion, diagnostic), two environments and two repeats. That is 24 executions per problem family. Measure variance first.
- **3B** — Size a held-out study from measured variance. Keep related trajectories together, freeze pre-decision code and context, randomize complete blocks and use independent tests. Track verified success, repeated mistakes, unnecessary interventions, check completion and timing, rejection of obsolete guidance, abstention, elapsed time, tokens and full cost.
- **4** — Consider automatic extraction and consolidation only after the curated diagnostic outperforms both baseline and old conclusion on unfamiliar cases without unacceptable regressions.
- **5** — Consider recipient- and version-specific selection only after it predicts held-out outcomes better than a fixed policy. Allow silence, raw evidence or a diagnostic. No novelty or real-model performance claim follows from these phases being proposed.

These later phases require separate evidence and spending decisions. The most valuable result could be learning when to leave an agent alone.
