# Subconscious Cognitive Kernel & Cross-Domain Totality (`v0.15.0` → `v1.0.0`)

- **Date:** 2026-12-07
- **Status:** Immortalised (Research Freeze + Pre-Build Architecture Spec + `/goal` Execution Baton)
- **Scope / Baseline:** `constant` (`main` @ `46d3476`, `v0.14.0` — 219/219 tests passing, zero clippy warnings)
- **Extends / Supersedes:** Extends [`2026-12-05-autonomic-nervous-system-and-reputation-shift.md`](2026-12-05-autonomic-nervous-system-and-reputation-shift.md) (superseding its incremental Wave 2–3 sketch with Waves A–D below while preserving all shipped Wave 1 `v0.14.0` invariants and traps).
- **Method & Sources:** Live arXiv API primary abstract fetches (`export.arxiv.org`), live web scour, 3 live X (`xsearch`) sweeps (~US$0.98 cumulative search cost + tokens, 2026-12-07), `isomorph`, `totality`, `novelty`, `potential` codebase walk across `src/`.
- **Author / Harness:** Hadi + Antigravity (`agy`)

---

## 1. Verbatim User Rulings & Product North Star

> *"Carry your coding agent's mind across any runtime." yep i love this please change and make sure we dont sound like a qa seucrity tool across all*

> *the way they make their robots, lets step out of constant first — how do we make a architecture or a framework for agents to use that actually is /isomorph with the human brain in the terms the cognition layer that we can get inspired by and /novelty to achieve something the anime Pluto did with how their perfect robots work*

> *ok wait but remember this tool should be for agents, thats the point of it, for agents to use subconsciously without the user typing if u get what i mean?*

> *Do me a favor, /immortalise and the /goal build everything*

**Non-negotiable product boundary (preserving [`VISION.md`](../VISION.md) & [`AGENTS.md`](../AGENTS.md)):**
- Constant is **portable, subconscious, falsifiable agent cognition** — **NOT** a QA/security linter, **NOT** a vector-memory RAG summary DB, **NOT** a multi-agent chat dashboard, **NOT** an API proxy, and **NOT** a hidden-spend background daemon.
- Every subconscious hook stays pure deterministic Rust (`<15ms`, `$0` token spend, silent on `90–95%+` of turns).
- Canonical state lives in atomic, `flock`-guarded files under `~/.constant/`; `~/.constant/index.sqlite` remains a strictly derived, freely rebuildable materialized view ([`src/index.rs:1-13`](../src/index.rs#L1-L13)).

---

## 2. Fetched External Evidence: 2025–Dec 2026 Agent Cognition Landscape & Empirical Massacre

### A. Primary arXiv Receipts (Fetched Directly via `export.arxiv.org` on 2026-12-07)

| Paper / Benchmark | arXiv ID & Date | Exact Primary Abstract Finding | Architectural Consequence for Constant |
|---|---|---|---|
| **Sleep-time Compute: Beyond Inference Scaling at Test-time** (Letta / UC Berkeley — Lin, Snell, Packer, Stoica, Gonzalez) | [`arXiv:2504.13171`](https://arxiv.org/abs/2504.13171) · 2025-04-17 | Offline pre-reasoning reduces active test-time compute by **~5×** on Stateful GSM-Symbolic & Stateful AIME, raises accuracy **+13%** (GSM-Symbolic) / **+18%** (AIME), amortizes multi-query cost **2.5×**. Efficacy correlates tightly with query predictability; open risk of stale/hallucinated memory overwrites. | Offline consolidation works *only* when verified against real outcomes; blind rewriting poisons waking runs ("bad dreams"). |
| **Cognitive Workspace: Active Memory Management for LLMs** | [`arXiv:2508.13171`](https://arxiv.org/abs/2508.13171) · 2025-08-08 | Active hierarchical working buffers achieve **58.6% memory reuse** (54–60%) vs. **0%** for passive RAG, with **17–18% net efficiency gain** despite 3.3× op counts ($p < 0.001$). | Passive top-K RAG is a dead end; active, curated working state wins. |
| **CL-bench: A Benchmark for Context Learning** | [`arXiv:2602.03587`](https://arxiv.org/abs/2602.03587) · 2026-02-03 | 500 complex contexts, 1,899 tasks, 31,607 rubrics. Ten frontier LMs solve only **17.2%** on average (best: GPT-5.1 at **23.7%**). | Raw long context does not equal learning rules/procedures from context. |
| **ODAR: Principled Adaptive Routing via Active Inference** | [`arXiv:2602.23681`](https://arxiv.org/abs/2602.23681) · 2026-02-27 | Free-energy routing between Fast/Slow agents balancing log-likelihood with epistemic uncertainty (varentropy) achieves **98.2% MATH**, **54.8% HLE**, cutting open-source compute **82%**. | Thinking-optimal routing must react to uncertainty/surprise, not uniform brute-force sampling. |
| **Continual Learning Bench (CL-Bench)** | [`arXiv:2606.05661`](https://arxiv.org/abs/2606.05661) · 2026-06-04 | 6 expert-validated stateful domains (including software engineering). Agents overfit immediate observations or fail cross-instance reuse; **naive in-context learning outperforms dedicated memory-management systems**. | Generic memory frameworks add overhead without behavioral gain. |
| **Silent Failure in LLM Agent Systems: The Entropy Principle** | [`arXiv:2606.08162`](https://arxiv.org/abs/2606.08162) · 2026-06-06 | Over **40,000+ controlled trials** and **100,000+ production interactions**. System disorder grows exponentially without external triggers: $S(t) = S_0 e^{\alpha t}$ across 22 intrinsic properties; proposes hard Physical Integrity Gates (PIG). | Closed self-reflecting loops decay monotonically; mandatory external ground-truth anchors are required. |
| **MemTrapBench: Benchmarking Cognitive Traps in LLM Memory Use** | [`arXiv:2608.20202`](https://arxiv.org/abs/2608.20202) · 2026-08-20 | Evaluates **Reasoning Fixation** (cognitive bias, trauma, task-boundary leakage) and **Belief Distortion** (1,050+ instances). **ALL 5 evaluated memory frameworks underperform the NO-MEMORY baseline**, with even the strongest suffering **>10% drops** (10–40% cited on X). | Dumping prose memories at Turn 0 actively harms System 2 reasoning; memory MUST be scope-fenced, toxicity-budgeted, and auto-invalidated. |
| **Memory-Centric Continual Learning for AI Agents (MCCL)** | [`arXiv:2610.29357`](https://arxiv.org/abs/2610.29357) · 2026-10-21 | Reframes memory from passive lookup to a 3-axis control problem (`substrates × assets × policies`) with inner state updates + outer metacognitive policy refinement judged strictly by **downstream action improvement**. | Memory must be evaluated by downstream task pass-rate lift, not recall Q&A. |
| **Continual-ARC: Measuring Skill Acquisition over a Working Lifetime** | [`arXiv:2611.14505`](https://arxiv.org/abs/2611.14505) · 2026-11-10 | Lifelong ARC-AGI stream scoring memory harnesses and weight-based learners on the same budget scale. Harness persistence failed to beat simple demo caching and gained little/nothing on unseen tasks without expert guidance; weight updates generalized. | *"The memory capability was available, but the judgment wasn't."* Notebooks alone fail; executable reflexes & verified counterfactual gating are needed. |

*(Secondary `[snippet-only]` academic references noted from web scour, not primary-fetched: `SkillCompiler` Oct 2026, `Hippo` Oct 2026, `Kumiho` Mar 2026, `BeliefMem` 2026, `GRADE` Jun 2026, Google DeepMind 17.2× multi-agent error amplification study `[volatile: verify primary PDF before citing externally]`.)*

### B. Live X Ecosystem Signals (2026-12-07 `xsearch`, 3 Runs)

- **Production "Dreaming" & Counter-Current:** Devin "Dreaming" (nightly self-improving user memory graph), Claude late-2026 wake-notes + offline consolidation wikis, Harvey wake-sleep legal agents ([status/2129623059904553017](https://x.com/i/status/2129623059904553017), [Letta/Packer](https://x.com/i/status/2127506868385763388)). Strong counter-current (Hatchery / independent builders): append-only raw event logs + SQL/FTS regularly beat lossy consolidation on strong models because **"bad dreams"** (hallucinated merges) corrupt state and erase provenance.
- **Empirical Skepticism:**
  - Daniel Lenton on Continual-ARC across OpenClaw/Hermes/Prime: *"the memory capability was available, but the judgment wasn't"* ([status/2120535187587268777](https://x.com/DanielLenton1/status/2120535187587268777)).
  - `MemTrapBench` 10–40% drops + trauma-induced tool avoidance ([status/2091309131353219197](https://x.com/godhearsw/status/2091309131353219197)).
  - `CL-Bench` naive ICL beating memory harnesses ([status/2063279754787397807](https://x.com/omarsar0/status/2063279754787397807)).
  - Sarah Wooders (Letta): benchmarks measure recall Q&A instead of cross-task improvement ([status/2112964548533907613](https://x.com/sarahwooders/status/2112964548533907613)).
  - Brittle self-invented memory rules ([status/2127566212968460302](https://x.com/itsnamgyu/status/2127566212968460302)), cron "wisdom" jobs failing ([status/2128734819408359749](https://x.com/mirrorquill_inf/status/2128734819408359749)), dependency-graph amnesia ([status/2119566380320333934](https://x.com/allTheYud/status/2119566380320333934)).
- **Fiction-Inspired AI on X (Graveyard / Precedent Check):**
  - **Already built (surface gimmick):** *Evangelion* MAGI 3-model voting (`just-every/magi`, `lordpba/AI_Magi`, [status/2128446171610026397](https://x.com/i/status/2128446171610026397)); *Disco Elysium* prompt-voice mods ([status/2095420077793329644](https://x.com/sylvechv/status/2095420077793329644)).
  - **Untouched in production:** *Pantheon* Flaw/Anchor homeostasis, *Bloodborne* Insight-to-Frenzy toxicity budgeting, *Evangelion* A.T. Field cognitive membranes + *Severance* intentional severing, *Hunter × Hunter* executable Nen Vows, *Earthsea* True-Name + *Chainsaw Man* anti-ghost-limb + *Talmudic* Shepardized dissent, and *Outer Wilds* / Thymic Negative Selection Dream Gating.

---

## 3. Cross-Domain Totality Map & Anti-Isomorphisms

**Anchors Diffed:** (1) *The Encyclopedia of Science Fiction* (SFE, 1979–2011 core ontology; lags frozen-weight LLM context rot), (2) *Stanford Encyclopedia of Philosophy* (Frame Problem 1969, Symbol Grounding 1990, Binding Problem, Extended Mind 1998; lags forkable synthetic minds), (3) 2026 Empirical Failure Taxonomy above.

| Source Domain & Mechanic | Exact Cognitive Law Extracted | 2026 Failure Mode Solved | Constant Kernel Primitive |
|---|---|---|---|
| ***Pluto*** (Tenma's Bias & Gesicht's Chip) + **Damasio Somatic Markers** | Neutral infinite simulation falls into coma; asymmetric lived bias/scars collapse infinite trees into priority. | Flat `1.0`-weight text notes; inability to build calibrated judgment (`Continual-ARC`). | **Scoped Somatic Engrams + Portable *Pluto* Chips** (`src/engram.rs`, `src/chip.rs`) |
| ***Pantheon*** (The Flaw & Relational Anchor) + ***Lord of the Mysteries*** (Anchors) | High-speed solipsistic cognition suffers exponential structural decay without external non-self anchors. | Exponential silent disorder $S_0 e^{\alpha t}$ ([`arXiv:2606.08162`](https://arxiv.org/abs/2606.08162)). | **External Anchor Pulse** (`unanchored_edits` heartbeat in `src/hook.rs`) |
| ***Bloodborne*** (Insight ↔ Frenzy) + **Aviation Sterile Cockpit** | Higher active knowledge lowers Frenzy resistance; shedding non-essential context under load preserves sanity. | `MemTrapBench` -10% to -40% accuracy loss from loaded context ([`arXiv:2608.20202`](https://arxiv.org/abs/2608.20202)). | **Deterministic Frenzy Meter + Sterile Cockpit Compaction + Whisper Budget** (`src/hook.rs`, `src/alembic/render.rs`) |
| ***Evangelion*** (A.T. Field vs. Instrumentality) + ***Severance*** (Innie/Outie) | Dissolving boundaries creates toxic soup; intentional memory severing breaks tunnel vision. | Cross-task contamination & Reasoning Fixation (`MemTrapBench`). | **Repo-Root A.T. Field Scoping + `RenderMode::Severed` (`constant ask --sever` / `--compare-severed`)** |
| ***Hunter × Hunter*** (Nen Vows & Restrictions) | Extreme self-imposed machine-enforced constraints shrink search space and multiply capability. | Practical Frame Problem; sprawling unfocused autonomous edits. | **Executable Vows** (`constant vow` / `constant_vow` generalizing `HookPolicy`) |
| ***Earthsea*** (True Names) + ***Chainsaw Man*** (Ghost-Limb Erasure) + ***Talmud* / Shepardizing** | Bind beliefs to verifiable ontology (hashes/symbols), keep immutable text + minority dissent, cascade `OVERRULED` automatically when reality shifts. | Stale memory poisoning & dependency amnesia. | **True-Name `engram_deps` + Sub-5ms Live Shepardizing (`GOOD_LAW` / `DISTINGUISHED` / `OVERRULED`)** |
| ***Outer Wilds*** (22-Min Loop + Rumor Map) + **Thymic Negative Selection** | Reset disposable worlds; kill every candidate rule/reflex that fails to beat baseline before releasing it to waking mind. | "Bad Dreams" in Letta/Devin/Claude; unverified consolidation. | **Thymic Dream Gate** (`constant dream` — counterfactual pinned-worktree replay gating in `src/dream.rs`) |

### Anti-Isomorphisms (Donor Laws Explicitly REJECTED)
1. **No biological single-body scarcity:** Software forks minds in parallel (`--compare-severed` races Full-Mind vs. Severed-Innie simultaneously).
2. **No biological reconstructive tape corruption:** The Dry Master (`~/.constant/snapshots/`) stays 100% immutable; derived beliefs evolve above it.
3. **No unbounded biological trauma (the *Pluto* / `MemTrapBench` trap):** Scars never fire globally — strictly fenced by canonical `repo_root` + exact True-Name file/symbol match + expiry/Shepardizing.
4. **No unverifiable biological sleep:** Software unit-tests dreams in detached worktrees *before* waking up.

### Falsified / Killed Gimmicks (Do NOT Resurrect)
- Fake emotion/mood prompts (`"curiosity: 0.8, fear: 0.4"`) → roleplay theater + triggers trauma fixation.
- Multi-agent brain-organ chatter committees (Amygdala Agent ↔ Planner Agent) → multi-agent error amplification & 10× latency/cost explosion.
- Blind cron "dreaming" overwriting `MEMORY.md` without counterfactual proof → causes bad dreams & loses to raw logs.
- Passive vector-embedding RAG over raw conversation turns → loses to naive ICL on `CL-Bench` and loses to zero memory on `MemTrapBench`.

---

## 4. Architecture & Implementation Spec (`v0.15.0` Cognitive Kernel)

### Storage & Invariant Contract (ARIES/Kreps Log Discipline)
- **Canonical durable files** (atomic temp-sibling + fsync + rename, `flock`-guarded):
  - `~/.constant/snapshots/` + `~/.constant/trail.jsonl` — immutable Dry Master tape (unchanged).
  - `~/.constant/engrams.jsonl` (lock: `~/.constant/.engrams.lock`) — canonical append/rewrite ledger of True-Name Engrams (`Scar`, `Dissent`, `Prior`, `Reflex`).
  - `~/.constant/killed-dreams.jsonl` — record of apoptosed dream candidates so failed rules aren't endlessly re-proposed.
  - `~/.constant/vows/<repo-hash>.json` — active task-scoped Executable Vows.
  - `~/.constant/hook-state/<session-id>.json` — monotonic per-session Frenzy, Anchor, and whisper-dedup state.
- **Derived materialized view:** `~/.constant/index.sqlite` ([`src/index.rs`](../src/index.rs)) mirrors Dry Master FTS5 + indexed `engrams` / `engram_deps` tables. Deleting `index.sqlite` loses zero data.
- **Vault purge parity ([`src/purge.rs`](../src/purge.rs)):** Expunging a Dry Master handle atomically prunes dependent engrams from `~/.constant/engrams.jsonl` and `index.sqlite` (Invariant #9).

### Waves A–D Deliverables (Building All 4 in `/goal`)

1. **Gate 0 (Empirical Local Probe — Pre-Build):**
   - Measure deterministic mechanical scar extraction across local Dry Master fixtures/sessions (if present, read-only, zero mutation of real stores) + verify `RenderMode::Severed` token/char reduction & signal isolation against `Full` and `Triage`.
2. **Wave A — Subconscious Reflexes (`src/alembic/render.rs`, `src/ask.rs`, `src/hook.rs`):**
   - `RenderMode::Severed` (`"severed"`): preserves strictly Turn 1 goal, `is_constraint_turn` directives, latest unresolved error, and `git_live_ground_truth`; strips 100% of prior assistant prose/hypotheses; reports exact `RenderStats`.
   - `constant ask --sever` & `--compare-severed` (plus MCP `sever` / `compare_severed` params): spawns Severed Innie arm (`<target>@severed`) in parallel RAII worktree for direct `Full vs. Severed` comparison in `DivergenceReport` & Cognitive Receipt.
   - Deterministic **Frenzy Score (`0..=100`)** + **`unanchored_edits`** Anchor Pulse inside `hook.rs` (`HookPolicy` backward-compatible defaults: `anchor_every = 5`, `frenzy_threshold = 70`, `somatic_whispers = true`, `whisper_budget_chars = 320`, `auto_sever = false`).
   - **Sterile Cockpit Compaction:** `compile_compaction_spine` drops noisy middle turns when `frenzy_score >= 60`, keeping Turn 1 + constraints + active Vow + live error + `GOOD_LAW` scars.
   - **Executable Vows (`constant vow set|show|clear`):** task-scoped `only_touch`, `forbid`, `anchor_every`, `strict_anchor`, `max_edits`, `expect`, `falsifier`, `ttl` enforced in `<5ms` across Claude Code, Codex (`apply_patch`), and Antigravity (`agy`).
3. **Wave B — True-Name Shepardized Engrams & Just-in-Time Somatic Whispers (`src/engram.rs`, `src/index.rs`, `src/hook.rs`, `src/purge.rs`):**
   - Zero-LLM mechanical scar harvester (`harvest_engrams_from_session`) triggered automatically on `record` and `hook stop` (`<15ms`, 0 tokens): extracts resolved failure→edit→fix arcs into redacted `Scar` + `Dissent` engrams with `TrueNameDep { file_path, blob_sha256, symbol_hint, commit_sha }`.
   - Sub-5ms live **Shepardizing** (`shepardize_for_path`) on `PreToolUse` (`Read`/`Edit`/`Write`/`apply_patch`/`edit_file`):
     - `blob_sha256 == live_sha` → `GOOD_LAW` (eligible to whisper).
     - `symbol_hint` present in live file → `DISTINGUISHED` (eligible at reduced weight).
     - Mutated incompatibly / deleted → `OVERRULED` (persisted with `HEAD` SHA, emits **0 chars**).
   - Silence-by-default whisper injection (`<= whisper_budget_chars`, max 2 per turn, session-deduplicated via `whispered_engram_ids`), citing exact `constant_recall` coordinates.
   - CLI: `constant engrams [list|add|overrule|shepardize|harvest]`.
4. **Wave C — Thymic Dream Gate (`src/dream.rs` — `constant dream`):**
   - `constant dream --harvest [--repo PATH] [--limit N] [--json]` (`$0`): harvests mechanical scars across archived Dry Masters + live-Shepardizes existing engrams.
   - `constant dream --audit-rules <FILE> --corpus <HANDLE|DIR> --targets <RT[:MODEL]> --verify-cmd <CMD> [--pin-commit] [--protect-tests] [--max-runs N] [--dry-run] [--json]`: splits rule sections (`## ...`) or tests unverified candidate engrams in pinned isolated worktrees against baseline (`Arm A: without` vs. `Arm B: with`).
   - Enforces **Thymic Negative Selection**: `PROMOTED` (`dream_verified = true`) only on verified lift with zero test tampering; `APOPTOSIS` marks engram `OVERRULED` and appends to `~/.constant/killed-dreams.jsonl`; `NEUTRAL` marked prunable.
5. **Wave D — Portable *Pluto* Chips (`src/chip.rs` — `constant chip`) + MCP (`src/mcp.rs`) + Docs/Version Sync (`v0.15.0`):**
   - `constant chip export | inspect | diff | graft` (`schema: "constant-chip/v1"`): redacted, SHA-256-verified, True-Name-anchored Cognitive Chips; `inspect` & `graft` live-Shepardize against target repo before importing only `GOOD_LAW` / `DISTINGUISHED` entries.
   - Upgrade `constant mcp` with lean, `<= 4,000`-char token-budgeted tools: `constant_vow`, `constant_engrams` (list/add/overrule/shepardize/export_chip/graft_chip), and `constant_dream` (harvest/audit_rules/verify_engrams), plus `sever` & `compare_severed` on `constant_ask` (12 lean tools total with self-recovering AX error contracts).
   - Sync `Cargo.toml` (`0.15.0`), `server.json`, `README.md`, `CHANGELOG.md`, `VISION.md`, `AGENTS.md`, `skills/constant/SKILL.md`, and full test suite + `cargo clippy --all-targets -- -D warnings`.

---

## 5. Implementation Verification Baseline *(Verified 2026-12-07)*

### Gate 0 Empirical Local Probe (Read-Only)
- Scanned 30 real Dry Master snapshots under `~/.constant/snapshots/` plus a clean negative-control fixture (zero writes to real stores):
  - `RenderMode::Severed` stripped **68.8%** average narrative/rationalization noise relative to `Full` while keeping Turn 1 goal, `is_constraint_turn` directives, latest unresolved errors, and live git ground truth intact.
  - Negative control emitted **0** false-positive mechanical scars.
  - Confirmed 3 mechanical scar patterns needed on real traces: resolved `error -> edit -> pass` arcs, repeated failure traps, and explicit user-corrected rejections (with stack-trace file path extraction).

### Build, Lint, & Automated Test Gate (`v0.15.0`)
- **`cargo clippy --all-targets -- -D warnings`:** PASS (**0 warnings, 0 errors**).
- **`cargo test --all`:** PASS (**230 passed, 0 failed, 0 ignored**):
  - `src/lib.rs` unit tests: **135 passed**
  - `tests/cli.rs` isolated CLI integration tests: **94 passed** (including 5 new end-to-end `v15_*` suites covering Waves A–D)
  - `tests/lib_api.rs` crate surface test: **1 passed**
- **`cargo build --release`:** PASS (`constant 0.15.0`, optimized binary built cleanly in 8.00s).

### Isolated Release Live Smoke & Latency Benchmark (Temp `HOME` + Temp Git Repos)
- **`constant --version`:** `constant 0.15.0`
- **Unscarred `PreToolUse` (`--harness claude`, 15 runs, full process spawn):** **13.07 ms p50** / **13.58 ms p95**, **0 bytes** injected (strict silence-by-default).
- **Scarred `PreToolUse` (`--harness claude`, 15 runs, fresh session IDs):** **17.00 ms p50** / **17.86 ms p95**, emitted 78-char whisper (`[constant:scar src/auth.rs] Never strip prefix before constant-time HMAC check`, well under 320-char budget), **0 bytes** on repeat touch in same session.
- **Auto-`OVERRULED` cascade:** Rewriting `src/auth.rs` without `verify_token` silenced the hook immediately (**0 bytes**) and persisted `status = "overruled"` (zero ghost-limbs).
- **Executable Vows (`constant vow set`):** Blocked out-of-scope edit with deterministic exit code `2`; accepts both `--only` and `--only-touch`.
- **Portable *Pluto* Chips (`constant chip export|inspect|graft`):** Exported signed `constant-chip/v1`, verified SHA-256 digest, and live-Shepardized + grafted into a clean second repo (`grafted: 1`, `skipped_overruled: 0`).
- **Thymic Dream Gate (`constant dream --harvest --json`):** Verified `$0` (`cost_usd: 0.0`) mechanical harvest + repo Shepardize sweep.
- **MCP Server (`constant mcp`):** `tools/list` returned **12** in-process tools (`constant_runtimes`, `constant_sessions`, `constant_record`, `constant_search`, `constant_recall`, `constant_carry`, `constant_rewind`, `constant_ask`, `constant_runs`, `constant_vow`, `constant_engrams`, `constant_dream`).

### Code & Documentation Inventory
- **New modules (3,646 LOC):** [`src/engram.rs`](../src/engram.rs) (2,118 LOC), [`src/dream.rs`](../src/dream.rs) (840 LOC), [`src/chip.rs`](../src/chip.rs) (688 LOC).
- **Modified source & tests:** [`src/alembic/render.rs`](../src/alembic/render.rs), [`src/ask.rs`](../src/ask.rs), [`src/hook.rs`](../src/hook.rs), [`src/index.rs`](../src/index.rs), [`src/lib.rs`](../src/lib.rs), [`src/mcp.rs`](../src/mcp.rs), [`src/purge.rs`](../src/purge.rs), [`src/replay.rs`](../src/replay.rs), [`tests/cli.rs`](../tests/cli.rs).
- **Synced manifests & docs (`v0.15.0`):** [`Cargo.toml`](../Cargo.toml), [`Cargo.lock`](../Cargo.lock), [`server.json`](../server.json), [`CHANGELOG.md`](../CHANGELOG.md), [`README.md`](../README.md), [`VISION.md`](../VISION.md), [`AGENTS.md`](../AGENTS.md), [`skills/constant/SKILL.md`](../skills/constant/SKILL.md).
