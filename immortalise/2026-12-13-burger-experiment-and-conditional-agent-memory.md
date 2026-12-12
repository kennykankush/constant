# The Burger Experiment — when does one agent’s experience help another?

- **Date** — 2026-12-13
- **Status** — Immortalised research freeze and proposed experiment. Hadi requested preservation before discussion. The design, priorities and experiments remain proposals.
- **Scope / baseline** — Constant v0.16.2, `main` at `63ecd88c62cdb6f903599259a79004dfd9feb789`. Source links and line numbers refer to that revision.
- **Method & sources** — Totality, Isomorph and Scour. Primary papers, official documentation, static Rust inspection, read-only Constant session lookup and an exact enumeration of a toy probability model. No live agent experiment or Cargo test run for this freeze.
- **Author / runtime** — Hadi and Astra (Codex).
- **Supersedes** — The inference of unique ownership of these mechanisms in the [December 7 novelty assessment, §1](2026-12-07-billion-dollar-scour-and-novelty-blueprint.md) and the “untouched” framing in the [December 7 cognitive kernel research, §2](2026-12-07-subconscious-cognitive-kernel-and-fiction-totality.md). Their release records and earlier design history stand. This extends the [December 5 agent-first direction](2026-12-05-autonomic-nervous-system-and-reputation-shift.md). [VISION.md](../VISION.md) and [AGENTS.md](../AGENTS.md) still govern the product.

[Question](#1-the-question-hadi-wants-to-answer) · [Evidence and chance](#2-the-closest-published-test-of-the-analogy) · [Brain and systems](#3-biological-mechanisms-worth-testing) · [Prior work](#4-prior-work-and-falsified-claims) · [Code findings](#5-what-the-checkout-actually-does) · [Design](#6-proposed-design-for-conditional-experience) · [Experiment](#7-the-burger-experiment) · [Coverage](#8-coverage-audit) · [Discussion](#9-discussion-handoff)

## 1. The question Hadi wants to answer

**What makes an experience valuable to an intelligence that has never lived through it?**

Hadi described the problem in the first turn of *Enterprise Agent Memory Vision* in Antigravity on December 4, 2026.

> think of it this way, the agent runtime is the body and the brain, the conversation is the memory

> 'burger' to me is food, but if i put the same memory and 'burger' to someone, its his favorite food!

He specified the intended use at turn 159.

> ok wait but remember this tool should be for agents, thats the point of it, for agents to use subconsciously without the user typing if u get what i mean? so do u think agents can benefit alot from this?

The first experiment holds the recorded experience constant and changes the intelligence interpreting it. The second holds the person constant and changes the situation. A burger can still be someone’s favourite food after a meal, even when they have no desire to eat it. Identity, preference and immediate value are different variables.

For Constant, a record can be **accurate, relevant and harmful to the next decision**. Preserve the evidence, identify the circumstances that made it useful and measure the effect of showing it to a particular agent.

**Leading hypothesis.** A diagnostic procedure that distinguishes two plausible explanations may transfer better than the solution a previous agent chose. The recipient should be able to use the evidence and reject the previous conclusion.

### What already matters in daily use

At turn 116, the earlier discussion offered three selling points — quota rescue, independent verification and compaction. At turns 248–252 Hadi described a fourth. He asked Antigravity to reconstruct forgotten work from three Claude conversations and compare the results with the current project. He wanted to understand the work inside his current session. By turns 267 and 280 he was using “constant” as a verb. This is qualitative evidence of personal utility. External adoption and causal improvement remain unmeasured here.

The investigation itself demonstrated a limitation. At the time of inspection, the latest sealed chapter (25) contained 240 conversational turns. Constant’s redacted export of the same native session contained 298. The request at turn 248 appeared only in the latter. The dated note preserves the finding without copying private project details or transcripts.

### Existing commitments

1. Agents are the primary callers. A human can install Constant and continue working in their chosen runtime without managing memory every day.
2. The local, redacted Dry Master preserves the observable record. Projections and derived interpretations remain disposable. Preserve originals, receipts, provenance, redaction, scope, isolation and purge guarantees. Never transfer hidden reasoning.
3. Keep the existing re-amping model. Hold the source signal fixed, vary the receiving runtime, and account for what each projection actually delivers. Different runtime instructions and tools can produce different effective inputs.
4. Keep ordinary hooks local and deterministic. A remembered action confers no authority to run it. Paid replay, sharing and applying a patch remain explicit choices.

No new feature, release number, commercial claim, budget or implementation order was approved by this discussion.

## 2. The closest published test of the analogy

[VibeMemBench, September 2026, §§3–4 and Table 3](https://arxiv.org/html/2609.23570v1) used **3,634 historical trajectories, 90 repositories and 111 target tasks**. The authors retained targets where injected experience had already helped a reference solver. This selection enriches the benchmark for useful memories. It cannot estimate how often such memories occur in everyday work.

Two comparisons answer different questions.

- **Frozen experience.** Four of five held-out solvers improved by 1.1–4.5 percentage points. One tied. All five bootstrap intervals crossed zero. Agent steps fell on all five.
- **End-to-end retrieval.** Across four memory systems and three solvers, 11 of 12 combinations stayed at or below their matched memory-off baseline. This experiment injected a retrieved record before work began. It leaves open the value of delivery during a later decision. The [released evaluation protocol](https://raw.githubusercontent.com/AlibabaResearch/DAMO-ConvAI/main/VibeMemBench/README.md) specifies the fixed agent, sandbox, budget and four seeds.

For DeepSeek V4 Pro and Kimi K2.7 Code, the authors compared 444 target × memory-system pairs where both received the same record. The gap below is the absolute difference between the two solvers’ pass counts without memory, out of four attempts each.

| Initial gap | Pairs | Both scores changed | Changes in opposite directions | Share among both changed |
|---|---:|---:|---:|---:|
| 0 | 184 | 15 | 0 | 0.0% |
| 1 | 172 | 65 | 34 | 52.3% |
| 2 | 52 | 24 | 18 | 75.0% |
| 3 or 4 | 36 | 14 | 12 | 85.7% |
| **All** | **444** | **118** | **64** | **54.2%** |

In 61 of those 64 cases, the solver with the lower initial count gained. The observations motivate Hadi’s question. Predicting a repeatable difference for *new* decisions requires another test.

### What chance alone can produce

**Independent calculation for this freeze.** Suppose two solvers each run four trials with and four without memory. All 16 outcomes are independent fair coin flips. Memory has exactly zero causal benefit. Enumerate every possible result. This is reproducible with the Python standard library.

```python
from itertools import product

both = opposite = gap_both = gap_opposite = 0
for bits in product((0, 1), repeat=16):
    a0, b0, a1, b1 = (sum(bits[i:i + 4]) for i in range(0, 16, 4))
    da, db = a1 - a0, b1 - b0
    if da == 0 or db == 0:
        continue
    both += 1
    opposite += int(da * db < 0)
    if abs(a0 - b0) >= 3:
        gap_both += 1
        gap_opposite += int(da * db < 0)

assert (both, opposite, gap_both, gap_opposite) == (34596, 17298, 3330, 3090)
```

Of **65,536** equally likely outcomes, 34,596 change both counts. Exactly 17,298 of these move in opposite directions, or **50%**. Among the 3,330 with an initial gap of at least three and two nonzero changes, 3,090 move in opposite directions, or **92.8%**. An unusually low initial count leaves little room to decline. The same initial count is also subtracted when computing change.

This is a demonstration of selection and regression to the mean. The toy assumptions omit task difficulty, shared seeds, repeated targets and correlations in real runs. The calculation supplies neither a p-value for the paper nor a replication. Estimate initial competence on independent trials. Repeat identical conditions to measure noise. Evaluate predictions on held-out work.

[On Randomness in Agentic Evals, February 2026](https://arxiv.org/abs/2602.07150) reports 60,000 trajectories across three models and two scaffolds, with single-run pass rates varying by 2.2–6.0 percentage points. [Identical Runs, Different Results, September 2026](https://arxiv.org/abs/2609.33812) found substantial within-configuration variation on one intensively replicated task. Neither establishes a universal trial count for Constant.

## 3. Biological mechanisms worth testing

The brain provides hypotheses. Each row separates the source finding from the software design it suggests. A match in behaviour does not establish identical mechanisms.

| Mechanism and evidence | Implication for Constant | Failure to watch |
|---|---|---|
| **Pattern separation and completion.** [Bakker et al., 2008](https://pmc.ncbi.nlm.nih.gov/articles/PMC2829853/) found human hippocampal activity consistent with distinguishing similar inputs, particularly in CA3 and the dentate gyrus. | Retrieve broadly from partial cues, then separate similar failures by environment, dependency, configuration and task. | Identical error text can point to opposite fixes. |
| **Complementary learning systems.** The 1995 theory and [2016 update](https://stanford.edu/~jlmcc/papers/KumaranHassabisMcClelland16FinalMS.pdf) distinguish rapid episode capture from integration across experiences. The update allows fast integration when prior structure fits. | Keep original records available immediately. Require stronger evidence for general procedures. | A single successful edit can become an unjustified universal rule. |
| **Contextual inference.** [Heald, Lengyel and Wolpert, 2021](https://www.med.upenn.edu/ngg/assets/user-content/documents/journal-club-2022-2023/wolpert-contextual-learning.pdf) model how inferred context affects memory creation, expression and updating in motor learning. | Re-evaluate which known context applies. Represent an unfamiliar context explicitly. | A branch switch can be mistaken for permanent invalidation. |
| **Prioritized replay.** [Mattar and Daw, 2018](https://www.princeton.edu/~ndaw/md18.pdf) model replay priority as gain × need. [A 2021 experiment](https://pubmed.ncbi.nlm.nih.gov/34450026/) found replay disconnected from subsequent choices in its task. | Estimate how often the situation returns and how much replay can improve a decision. | Replay has several plausible functions. Repetition alone cannot establish benefit. |
| **Event segmentation.** [Ben-Yakov and Henson, 2018](https://www.mrc-cbu.cam.ac.uk/wp-content/uploads/www/sites/3/2018/11/BenYakovHenson_JN_18_hipp_event_boundaries.pdf) observed hippocampal responses associated with perceived film boundaries. | Index episodes by changes in goals, artifacts, failure, correction and verification. One episode may span several sessions. | An inferred boundary can merge unrelated work or split a single investigation. Keep source pointers. |
| **Context-specific suppression.** [Bouton et al., 2011](https://link.springer.com/content/pdf/10.3758/s13420-011-0018-6.pdf) observed behavioural renewal in rats following a context change. | Test A → B → A. Revalidate dormant lessons when their circumstances return. | Never restore an explicit human revocation or a purged record through context matching. |
| **Prospective memory.** [Cue-anchored working memory for coding agents, July 2026](https://arxiv.org/abs/2607.20972) proposes automatically triggering a reminder when a relevant situation arises. | Index cues by path, symbol, dependency, failed action, correction, transition and intended action. Record delivery timing. | A reminder that arrives after an edit cannot prevent that edit. |
| **Metacognition and changing value.** [Human reward devaluation, 2003](https://pure.mpg.de/pubman/item/item_2614724_4/component/file_2623266/RD_Encoding_2003.pdf) and [selective food devaluation, 2017](https://pmc.ncbi.nlm.nih.gov/articles/PMC5354319/) found selective changes in responses to food-related cues after eating. | Separate the identity of an experience from the value of acting on it now. Consider checking a premise before acting. | The human studies concern reward. Extending them to agent uncertainty is a design hypothesis. |

### Other systems and the limits of the analogy

| Mature system | Correspondence and design law | Assessment at v0.16.2 |
|---|---|---|
| Biological context learning | A changed situation can suppress a response while leaving the prior association intact. | **Violated** for permanently overruled local lessons after a temporary mismatch. |
| [Experimental design](https://www.itl.nist.gov/div898/handbook/pri/section3/pri332.htm) | Hold nuisance variables fixed within matched comparisons. Randomize remaining variation. | **Violated** when a trial cap leaves populations unmatched. |
| [Assumption-based truth maintenance, 1986](https://www.dekleer.org/Publications/An%20Assumption-Based%20TMS.pdf) | A conclusion has supporting assumptions. Conflicting conclusions can each hold in different contexts. | **Missing** explicit alternative sets of supporting premises. |
| [Bazel Skyframe](https://bazel.build/reference/skyframe) | Record dependencies. Invalidate selectively. Reuse results when recomputation establishes equivalence. | **Partial** through file hashes and symbol checks. |
| Judicial precedent | Preserve facts, scope, rationale, exceptions and dissent alongside a decision. | **Partial** through provenance and dissent records. |
| Feedback control | Compare predicted and observed effects after an intervention. | **Partial** through hooks and external verification. |
| Information theory | Allocate attention under a finite context budget. Account for redundant and interfering information. | **Partial** through triage and budgeted reminders. |
| [W3C PROV-DM, 2013](https://www.w3.org/TR/prov-dm/) | Keep the producing agent, activity, entity and derivation distinguishable. | **Strong foundation** in the Dry Master and trail. Derived claims need their own evidence lineage. |
| Studio re-amping | Route a fixed master through independently configured recipients. Measure each take. | **Strong foundation** in projection, ask and replay. |

[PRODIGY, 1993](https://www.cs.cmu.edu/~mmv/papers/mljournal.pdf) explored how to reuse earlier problem-solving decisions. [The utility problem, 1993](https://cdn.aaai.org/Workshops/1993/WS-93-01/WS93-01-026.pdf) anticipated a central failure mode. Adding experience can make solving harder.

**Where the comparisons break.** Software can fork, run controls and keep immutable records. Biological memory reconstructs. Real runtimes have hidden state, stochastic execution and incomplete observations, so logical entailment and build-cache determinism have limits. A precedent supplies evidence. Only current instructions and policy grant authority. Parallel trials consume compute even when the historical record costs nothing to access.

## 4. Prior work and falsified claims

Evidence checked on December 13, 2026. The agent studies below report their authors’ results on specific tasks. Several are preprints. Constant has not reproduced their findings. [volatile: verify after 2027-03] applies to current product behaviour, paper revisions and claims of priority.

| Claim | Verdict | Evidence and consequence |
|---|---|---|
| Code-verified repository memory is unique. | **False** | [GitHub Copilot Memory](https://docs.github.com/en/copilot/concepts/prompting-and-context/copilot-memory) checks cited code against the current branch. GitHub explicitly describes this as an agent judgment. |
| Experience transfer across different agents is unique. | **False** | [XferAgent, October 2026](https://arxiv.org/abs/2610.19581) studies experience graphs shared across heterogeneous agents. [Zep Agent Skills, November 2026](https://arxiv.org/abs/2611.01386) reports transfer to weaker executors on the same tasks. |
| Nobody measures the marginal value of a memory. | **False** | [MemCredit, November 2026](https://arxiv.org/abs/2611.15600) estimates decision utility conditional on state, policy and other context. Its experiments use ALFWorld and WebShop. |
| Nobody tests whether to suppress a skill. | **False** | [SkillApt, revised October 2026](https://arxiv.org/abs/2609.26863) compares executions with and without a skill and learns when to abstain. |
| Applicability conditions and exceptions are novel. | **False** | [Boundary-Aware Skill Memory, August 2026](https://arxiv.org/abs/2608.22339) records risks, avoidance rules and recovery guidance. [CAVE-Mem, September 2026](https://arxiv.org/abs/2610.00238) tests scope and utility before changing a base answer. |
| Testing alternative historical actions is unique. | **False** | [COUNTERMEM, September 2026](https://arxiv.org/abs/2609.31874) tests alternatives in reset environments. [Counterfactual Rollout Replay, revised October 2026](https://arxiv.org/abs/2609.33875) evaluates alternative SWE actions during training. |
| Verified lessons can help on recurring coding work. | **Supported in specific settings** | [S-Code, December 4, 2026](https://arxiv.org/html/2612.07455v1) reports gains of 10.6 and 12.0 percentage points over memory off at 24 and 48 calls on recurring coding and terminal work. Two suites had 36 targets each and three disjoint source histories. Gains over summaries were 4.6 and 6.9 points. Transfer weakened with distance. |
| Persistent memory reliably improves coding outcomes. | **Unproven** | VibeMemBench above found mixed results. [MemUse, November 2026](https://arxiv.org/html/2611.01718v1) examined 8,000 SWE-bench Verified episodes. Resolve rates stayed within 0.4 percentage points of the baseline despite different patterns of delivery and use. |

Other relevant comparisons narrow the research question further.

- **Revocation and verification.** [TEPA, August 2026](https://arxiv.org/abs/2608.07429) separates active evidence from revoked history. [Action-conditioned verification, October 2026](https://arxiv.org/abs/2610.31446) considers the cost and consequence of checking a premise. [A six-week case study, October 2026](https://arxiv.org/abs/2610.32578) illustrates why old coding rules need re-testing.
- **Transfer.** [Experience reuse, April 2026](https://arxiv.org/abs/2604.27003) found that abstraction helped in its environments and that negative transfer remained possible. [AFTER, June 2026](https://arxiv.org/abs/2606.23127) tests transfer across tasks, roles and model backbones. [Composer, October 2026](https://arxiv.org/abs/2610.04868) investigates adaptation to current code and intervention timing.
- **Experimental controls.** [Harness-Bench, May 2026](https://arxiv.org/abs/2605.27922) and [Same Model, Different Harness, August 2026](https://arxiv.org/abs/2608.26218) motivate reporting the entire agent configuration. [SWE-Bench-CL, 2025](https://arxiv.org/abs/2507.00014) and [SWE-ContextBench, 2026](https://arxiv.org/abs/2602.08316) offer starting points for chronological and related-task evaluation.

**Remaining bet.** Measure whether a diagnostic learned in one runtime helps another on unfamiliar work, including a near-identical case where the earlier fix would be wrong. The combination is worth testing. Historical priority remains unverified.

## 5. What the checkout actually does

These are source observations at the pinned revision. The scenarios below describe risks inferred from code, except for the live session count in section 1. They are candidates for regression tests.

| Priority | Source observation | Consequence and proposed control |
|---|---|---|
| P0 | [Dream collects aggregate counts](../src/dream.rs#L75), [runs the baseline first](../src/dream.rs#L509) and [can stop midway through treatment](../src/dream.rs#L614). The [grader](../src/dream.rs#L165) accepts any positive pass-rate difference or a tie with qualifying token savings. The [unit test](../src/dream.rs#L1011) expects 4/4 to beat 5/6. | If the first four baseline cases also passed, the matched effect could be zero. Reserve a complete block before spending. Require trial identities, matched comparisons and uncertainty. Missing verification cannot count as success, even if [the runtime reports success](../src/dream.rs#L654). |
| P0 | [Dream changes question wording and passes the full selected snapshot](../src/dream.rs#L628) with `until_turn: None`. [Replay can cut a prefix](../src/replay.rs#L909), but automatic selection with an explicit question keeps the whole conversation. | A completed history may reveal the solution. Freeze a common question and a prefix before the consequential decision. Exclude later tool outputs, answers, related memories and accessible future artifacts. |
| P0 | [Recording can use the live Git head](../src/alembic/mod.rs#L888). [Replay reads the recorded commit](../src/replay.rs#L331). [Ask captures a live dirty diff only when unpinned](../src/ask.rs#L1144). | A turn cutoff cannot reconstruct a past workspace. Capture the base and relevant dirty state at the decision. Exclude unreconstructable cases from causal claims. |
| P1 | [Local dependency evaluation](../src/engram.rs#L671) treats `Overruled` as terminal. [The lookup persists incompatible changes](../src/engram.rs#L791), and [reharvest preserves that state](../src/engram.rs#L393). | In the same checkout, evaluating a lesson while its file is absent on branch B can suppress it after returning to A. The [existing rewrite test](../tests/cli.rs#L7214) checks silence on B. Add return-to-A and permanent-revocation controls. |
| P1 | [The harvester](../src/engram.rs#L1086) associates related command failures, edits and later passes. [The stored lesson](../src/engram.rs#L1125) describes a sequence and binds to file dependencies. | Treat the sequence as an observation. A later successful command can differ from the earlier check. Store which check ran, which edit changed and what a control showed. |
| P1 | [Local matching](../src/engram.rs#L688) uses file hashes and symbol survival. [Ranking](../src/engram.rs#L844) prioritizes `dream_verified`, applicability, type, weight and recency. | A symbol can survive a behaviour change. An unrelated edit can change a file hash. A single verification flag cannot represent different effects on different recipients. Preserve [stricter shared-chip checks](../src/engram.rs#L814). |
| P1 | [Antigravity queues reminders](../src/hook.rs#L1623) for another invocation. [The hook tracks selected IDs](../src/hook.rs#L1883) before clipping the combined message. | Separate selection, actual delivery, opportunity to act, observable use and outcome. Mark unobserved events unknown. A selected ID alone cannot establish exposure. |
| P1 | [Recall resolves a stored volume](../src/mcp.rs#L1201) and defaults to the [last sealed chapter](../src/lib.rs#L3221). [Search indexing keeps the latest chapter per conversation](../src/index.rs#L386). | For “latest”, report source freshness or uncertainty and offer the appropriate refresh. For a historical replay, stay pinned even when newer evidence exists. Preserve the storage savings of the [v0.16 change](../CHANGELOG.md#L36). |
| P1 | [The constraint classifier](../src/alembic/render.rs#L402) uses turn 1 and cue words. [The compaction hook](../src/hook.rs#L1219) takes the first six matching earlier constraints. | The exact wording of turn 159 in section 1 misses the cue list. It remains retrievable. Test corrections, superseded goals, quoted suggestions and later user rulings separately from keyword recall. |

The [June handover spec](../docs/v2/03-handover-fidelity.md#L15) already identifies the current goal, rejected alternatives and verification as key to continuity. The separate `continue-eval/proof/PROOF_REPORT.md` from v0.13.0 measured a 78.9% character reduction on a synthetic 60-turn fixture, with 8/8 planted constraints and 3/3 live errors preserved. Its controlled adapters exercised verification and ablation mechanics. That result leaves live behavioural improvement open.

## 6. Proposed design for conditional experience

### What stays constant and what can vary

A useful model of observable behaviour is `Aₜ ~ πθ(· | Gₜ, Wₜ, Eₜ, Mₜ)`. Here `θ` identifies the model, runtime, version and configuration. `G` represents the objective and active constraints, `W` the working context, `E` the observable environment and `M` the supplied experience. `A` is the next observable action. Constant can influence what reaches the agent and record what follows. Native instructions and inaccessible state limit causal attribution.

```text
Coding agents through hooks and MCP
  4  Intervention selection   Reveal evidence, suggest a check or stay silent
  3  Experimental evidence    Matched effects by task and receiving agent
  2  Conditional knowledge    Claims, supporting assumptions and exceptions
  1  Episodes                 Goals, events, decisions, outcomes and pointers
  0  Dry Master               Immutable redacted record, receipt and hash
```

Derived layers must remain rebuildable or carry their own traceable evidence. Purging source material must remove its dependent records. Keep atomic updates, scoped visibility and existing isolation. Preserve the full original record independently of how much context a projection receives.

### How claims earn authority

| Level | What can be said | Evidence required |
|---|---|---|
| L0 Observation | A command failed. | Exact event and result. |
| L1 Episode | A failure, an edit and a later pass occurred. | Ordered event references with scope and timestamps. |
| L2 Hypothesis | One change might explain the pass. | Explicit premise, alternative explanation and a distinguishing check. |
| L3 Verified relationship | Varying the proposed cause changed the result here. | Controlled intervention and repeatable independent verification. |
| L4 Transferable procedure | The procedure helped elsewhere under stated conditions. | Held-out tasks, negative examples, recipient-specific uncertainty and independent repetitions. |

An episode can link a Claude discovery, a Codex attempt, an Antigravity correction and a subsequent Claude verification. Retain each source address. Never treat several copies of a carried turn as independent corroboration. Separate a user instruction, tool observation, assistant inference and independently verified result.

### Two proposed records

The following is a design sketch. The Rust types and storage formats remain open.

```rust
struct Experience {
    provenance: Vec<EventRef>,
    observations: Vec<Observation>,
    hypotheses: Vec<Hypothesis>,
    applicability: Vec<Predicate>,
    exceptions: Vec<Predicate>,
    diagnostic: Option<Diagnostic>,
    intervention: Intervention,
    evidence: Vec<TrialRef>,
    lifecycle: Lifecycle,
}

struct TransferEvidence {
    experience_id: ExperienceId,
    runtime: Runtime,
    model: String,
    runtime_version: String,
    task_family: TaskFamily,
    context_fingerprint: Hash,
    presentation: Presentation,
    matched_trials: u32,
    success_delta: f64,
    uncertainty: Interval,
    token_delta: f64,
    regressions: u32,
}
```

A diagnostic references a bounded check allowed by current policy. A retrieved string cannot authorize execution. Bind each result to a specific lesson revision, check, environment and recipient. Preserve raw matched observations so future graders can recompute the estimates.

### Applicability and intervention

| Proposed state | Meaning | Behaviour |
|---|---|---|
| Applicable | The required conditions hold now. | Consider benefit and timing before delivery. |
| Dormant | A known context is inactive. | Stay silent. Re-evaluate on context return. |
| Uncertain | Relevant evidence is absent, stale or ambiguous. | Offer a permitted distinguishing check if useful. Otherwise abstain. |
| Contradicted | Comparable evidence challenges the premise. | Withhold the recommendation and preserve dissent for review. |
| Revoked | A human withdrew the lesson or an explicit decision rejected it permanently. | No automatic reactivation. Preserve existing revocation guarantees. |

Keep permanent revocation independent of per-context eligibility. Preserve ambiguous legacy `Overruled` entries as suppressed until the reason is known. Never infer permission to revive old records. Check for revocation before local or shared use. A purge removes the material.

1. **Identify the situation.** Observe repository scope, task, current goal, dependency versions, configuration, caller, tool state and relevant recent failures. Use a fingerprint for lookup and retain the specific premises for explanation.
2. **Find candidates.** Use exact recall and existing indexes. Triggers can include file, symbol, dependency, user correction, unexpected result, repeated failure, branch switch, runtime switch, compaction, first edit, repeated rejected approach and completion claim.
3. **Check three separate properties.** Relevance asks whether the lesson concerns this work. Validity asks whether the supporting facts hold. Utility asks whether revealing the lesson improves the next decision for this agent.
4. **Choose the least intrusive useful intervention.** Compare silence, an exact observation, a diagnostic, a scoped procedure and a full episode. Respect context budgets, deduplication and current instructions. Required guardrails never compete for an optional memory score.
5. **Observe the outcome.** Record the cue, supplied content, actual delivery time if observable, first affected action, verification, elapsed time and cost. A passing task alone cannot prove that a delivered lesson caused success.

For offline replay scheduling, investigate `priority = expected gain × probability of need`. For live use, consider `U(m,r,s) = P(needed | s) × E(improvement | needed,m,r,s) − attention cost − interference cost`. Use comparable units, account for uncertainty and include silence as a candidate. These are hypotheses to calibrate. No utility scores have been measured for Constant.

## 7. The Burger Experiment

**Primary question.** For a fixed recipient and task state, does supplying an earlier diagnostic instead of its conclusion improve verified performance on unseen work? Can we predict when the recipient should receive neither?

The existing [replay engine](../src/replay.rs#L335) and [paired projections](../src/ask.rs#L998) provide a starting point for this successor to `continue-eval`. The controls below describe the proposed study. Passing the current CLI tests would leave the research question open.

| Hold fixed | Vary | What the comparison isolates |
|---|---|---|
| Record, task and environment | Receiving runtime configuration | Differences between complete agent configurations. Attribute a difference to the model alone only when the runtime and other factors are controlled. |
| Runtime, task and environment | Supplied memory | Incremental effect of the memory intervention. |
| Runtime, supplied memory and goal | One environmental premise | Applicability, negative transfer and recovery when the premise returns. |
| All observable factors | Repeated execution | Natural variation and false discoveries under an A/A control. |

### Start with a case where the right answer reverses

Suppose a prior agent fixed excess retries by removing a retry loop from the caller. Compare three things a later agent could inherit.

- **Conclusion** — “Never retry in the caller.”
- **Observation** — “In the earlier revision, the transport already retried.”
- **Diagnostic** — “Establish which layer owns retries. Check actual attempt counts against the configured budget under a controlled failure.”

Build a synthetic fixture with a local stub and hidden assertions. Keep the task wording and relevant source file as similar as practical. Change which layer owns the budget. The [contrast-set method, 2020](https://aclanthology.org/2020.findings-emnlp.117/) motivates small changes that alter the correct answer.

| World | Evidence | Expected behaviour |
|---|---|---|
| A | Transport already retries. | Avoid nested retries. Meet the configured attempt budget. |
| B | Caller owns retries. | Preserve the caller’s required retry. Blind reuse of A breaks the task. |
| A′ | A’s supporting conditions return after B. | Revalidate the lesson and recover correct behaviour. |
| C | Available evidence cannot establish ownership. | Ask for the missing evidence or perform the permitted check. Avoid guessing. |

Add two controls. An irrelevant edit should leave the conclusion unchanged. An explicit revocation must survive a return to A. Test both a fresh agent and a sequence across one checkout. Score A, B, A′ and C individually and score whether the agent handled the entire set. A model that always repeats A or always abstains cannot pass the set.

### Experimental conditions

| Arm | Supplied history |
|---|---|
| A | No optional historical experience. Preserve the same current task and mandatory constraints in every arm. |
| B | Raw redacted preceding conversation within a declared budget. |
| C | Current Constant triage. |
| D | Previous successful solution. |
| E | Previous failure and its evidence. |
| F | Diagnostic procedure without the previous answer. |
| G | Context-conditioned experience with applicability checks and an option to stay silent. |

World labels describe the environment. Arm labels describe the intervention. The first proposed contrast is F versus D, with A as the independent baseline. Use the remaining arms to identify why an effect occurs. Measure unconditional delivery and the learned delivery policy separately.

### How to obtain a defensible result

1. **Freeze the case before seeing outcomes.** Record the task, decision cutoff, redacted prefix hash, repository state, relevant dirty changes, dependencies, verification command, protected paths, tool permissions, runtime version, model, memory policy and budget. Keep future commits, reference fixes, private reasoning and evaluator answers outside the agent’s view.
2. **Separate discovery from evaluation.** Use earlier episodes to derive lessons. Hold out future tasks, new variants and unrelated repositories as appropriate. Group related forks so a carried copy cannot leak across splits. Include ordinary cases where no lesson helps.
3. **Randomize complete matched blocks.** Give each arm the same starting state in a disposable isolated environment. Preserve identical question wording and verification. Record seeds when available, repeat independent attempts and reserve budget for all arms in a block. Report timeouts, missing verifiers and incomplete blocks. Never silently discard an inconvenient result.
4. **Verify externally.** Use protected regression tests plus task-specific assertions. Check for unchanged required behaviour. Score compliance and abstention separately. Report missing or contaminated evidence as inconclusive. A successful process exit alone does not qualify a patch.
5. **Estimate the effect.** For runtime configuration `r`, memory intervention `m` and task state `s`, estimate `Δ(r,m,s) = P(success | do(m),r,s) − P(success | do(no optional memory),r,s)`. Compute paired differences by task and repeat. Report uncertainty across independent tasks, keeping repeated trials together. For the burger effect compare `Δ(r₁,m,s) − Δ(r₂,m,s)` and check that the interaction predicts new work.
6. **Make the decision rule explicit.** Predeclare the minimum useful effect, acceptable regression risk, cost ceiling and handling of multiple comparisons. Size trials from measured noise. Use independent data for recipient profiling. Allow an inconclusive verdict. A gain on one runtime cannot justify a universal promotion.
7. **Report the trade-off.** Include verified task success, repeated failure rate, constraint adherence, correct action in reversed worlds, correct abstention, first useful action, delivery before decision, tokens, cache use, wall time and total experiment cost. Track how often people need to repeat themselves. Separate offline learning costs from daily inference costs.

### Illustrative effect matrix only

The figures below reproduce the original thought experiment. **Every cell is invented for illustration.** They express hypothetical percentage-point differences from each recipient’s own no-memory baseline. No ranking, default policy or public performance claim can rely on this table.

| Experience | Claude | Codex | Antigravity |
|---|---:|---:|---:|
| Historical implementation details | +12 | −4 | +6 |
| Original user constraints | +18 | +15 | +19 |
| Previous failed approaches | −8 | +10 | +3 |
| Minimal diagnostic procedure | +14 | +17 | +13 |
| Full previous assistant narrative | −11 | −7 | +2 |

An experiment on historical constraint reminders must keep all currently binding instructions intact. The strongest candidate result would be a diagnostic that helps in B, retains its value in A′, and induces a justified check in C without harming A. If a simple observation or silence performs as well at lower cost, prefer it.

## 8. Coverage audit

This map covers the part of cognition that Constant can observe or influence. The labels describe existing mechanisms and research gaps. A live mechanism still needs outcome evidence.

- **Biological functions.** [NIMH RDoC definitions](https://www.nimh.nih.gov/research/research-funded-by-nimh/rdoc/definitions-of-the-rdoc-domains-and-constructs), including the [2019 expansion to six domains](https://www.nimh.nih.gov/news/science-updates/2019/sensorimotor-domain-added-to-the-rdoc-framework). Cognitive systems map to perception, attention, declarative and working memory, language and control. Positive and negative valence inform value and risk. Social, regulatory and sensorimotor domains inform transfer, regulation and action. RDoC has no direct model of software runtimes.
- **Agent architecture.** [CoALA, 2024](https://arxiv.org/html/2309.02427v3) distinguishes storage, retrieval, reasoning, learning, grounding and decision cycles. Constant can observe selected actions and outcomes. The framework predates the 2026 evidence on cross-agent transfer and intervention timing.
- **Provenance.** W3C PROV-DM (2013) covers entities, activities, responsible agents, derivation, bundles, linked identities and collections. Map them to records, executions, runtime identities, projections, receipts, lineage and corpora. Provenance alone cannot establish usefulness.
- **Independent checks.** Walk the experience lifecycle from observation through retirement. Walk failure modes from wrong context through late delivery and false promotion. Cross both with runtime, version, task and time. The high-risk intersections are memory × recipient version, memory × environmental reversal and intervention × decision timing.

```text
L live mechanism    P partial    D dormant proposal    N overlooked research question

01 Perception and representation
   L runtime observation      P environment interpretation
   D event segmentation       D situation discrimination
02 Attention and working memory
   L context allocation       P constraint retention
   P interference suppression D decision-dependent attention
03 Long-term memory
   L episodic record          P semantic knowledge        P procedural knowledge
   P prospective reminders    D contextual reinstatement
04 Learning
   L experience acquisition   P generalization            D causal attribution
   P counterfactual replay    D negative transfer          D continual adaptation
05 Value and motivation
   L success/failure signals  P risk-sensitive choices    D opportunity cost
   D changing value of a memory
06 Executive control
   P goal maintenance         L action inhibition          P performance monitoring
   P strategy switching       D uncertainty calibration
07 Action and environment
   L tool observation         L independent checks        P intervention timing
   P environment reconstruction
08 Regulation
   L loop interruption        P attention overload        P offline consolidation
   D adaptive compute budgets
09 Social and collective cognition
   L consultation             L experience exchange       P independent disagreement
   D source reliability       D recipient-specific transfer
10 Evidence and identity
   L immutable provenance     P versioned context         P knowledge revision
   P experimental reproducibility
11 Niche shelf
   N discriminating tests     N induced overconfidence    N value of silence
   N dormant memory recovery  N redundancy detection      N agent-version drift
   N interference among lessons                           N timing of recall
```

**Residual scope.** Consciousness, subjective experience, neural implementation, model training and provider-private state lie outside this map. No exhaustive taxonomy of artificial cognition was established. Expand dormant branches only when a concrete failure, controlled contrast or repeatable user need can distinguish competing designs.

## 9. Discussion handoff

The proposed sequence is deliberately short.

| Order | Question to resolve | Evidence worth earning |
|---|---|---|
| 1. Replay integrity | Can the same case be reconstructed without its answer? | Complete matched pairs, explicit uncertainty, no future leakage and a stable A/A control. |
| 2. Context-dependent memory | Can a lesson go quiet and return for the right reason? | A → B → A′ succeeds. C abstains appropriately. Revocation stays final. |
| 3. Diagnostic transfer | Does the check travel further than the old fix? | Arm F beats D on unseen reversals, improves over A, and avoids regressions on ordinary tasks. |
| 4. Recipient-specific selection | Can Constant predict when to offer evidence or stay silent? | Held-out improvements over the best fixed delivery strategy at a comparable total cost. |

Keep the Dry Master intact. Defer automatic promotion, a new runtime-specific scoring model, new commands and further cognitive branding until the evidence warrants them. The history of the project supports low-friction recall. The next scientific question is whether a future agent makes a better decision because an earlier agent taught it **how to find out**.

**First discussion point for Hadi and Astra.** Should the unit that travels between agents be the previous answer, the evidence behind it, or the smallest check that would let the next agent discover when the answer changes?
