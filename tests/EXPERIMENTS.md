# How to check the Burger Experiment offline

The [research note](../immortalise/2026-12-13-burger-experiment-and-conditional-agent-memory.md) asks when a lesson helps a different recipient. This first fixture checks that Constant can *measure* opposite effects. Both recipients follow scripts. A passing test establishes the behaviour of the experiment runner only.

## Run the fixture

From the Constant checkout with the locked Cargo dependencies cached, Git and Python 3.9+ available, run the following command.

```sh
cargo test --locked --offline --test cli experiment::burger_experiment -- --nocapture
```

[The integration test](cli/experiment.rs) creates its own home, local repository, four Git commits, synthetic redacted histories and two local adapters. It runs the built CLI and scores worktree behaviour with a [separate verifier](fixtures/burger/verify.py). No provider account or external evaluation repository is required.

The [task](fixtures/burger/) requires exactly two attempts on failure. The transport owns retries in A, the caller in B, then the transport again in A′. C withholds ownership information. In C the recipient must report the missing evidence and leave the caller alone. A separate branch test switches an actual checkout, restores a dormant lesson, and checks that an explicit withdrawal survives a matching chip.

## Read the result

Each recipient sees the same three conditions in each world, twice. The baseline receives no historical advice. One treatment offers the previous conclusion, the other asks for a measurement. The fixture hard-codes how each recipient responds. The expected pass counts are below.

| Scripted recipient | No advice | Previous conclusion | Diagnostic |
|---|---:|---:|---:|
| `burger` leaves the original caller alone by default | 2/8 | 4/8 | 8/8 |
| `inspector` measures by default | 8/8 | 4/8 | 8/8 |

The conclusion therefore moves the two scores by +25 and −50 percentage points. Check `outcomes[].per_target` before looking at totals. Dream reports the conflicting result as `INCONCLUSIVE`. The test also checks that a cap of 47 starts zero executions, a cap of 48 completes the design, and the future assistant reply, tool output and title never enter the adapter payload.

## What the runner holds fixed

- Replay and Dream cut the redacted record at the selected decision. Automatic mode chooses the final user request even when Replay receives a replacement question. The first user request, when it has no earlier context, stays in the prefix without subsequent tool traffic. An explicit later cutoff can intentionally include an answer. Curate it accordingly.
- For a worktree run, the default captures one base commit and tracked diff per case. Untracked files are excluded. `--pin-commit` requires a commit already present in the input record. `--decision-commit SHA` selects a known committed state for all cases. Use one of those options when appropriate. A recording made later can have a later Git stamp.
- Inspect `workspace`, `base_commit`, `tracked_patch_sha256`, `prefix_sha256` and `question_sha256` in the case receipt. `historical_state_verified` stays false. Git cannot infer an earlier dirty tree from a later snapshot. A detached worktree also shares repository history. For independent live studies, keep future commits, external answers, caches, agent memory and grader inputs out of reach separately.
- Every case and repeat forms one block. The scheduler randomizes arm order inside each block. A block uses the same targets, base state, question and verifier. Dream appends the redacted candidate to the common question. In `blocks[].order` zero is the control and 1 through N refer to the candidates in output order. The corresponding `run_ids` follow dispatch order.
- The trial cap counts target executions, including all controls and repeated trials. It does not cap dollars or per-agent tool calls. Preview with `--dry-run --json`. An insufficient cap rejects Replay before dispatch. Dream returns unscored candidates with `within_budget: false`. No candidate receives a partial budget.

## Interpret evidence conservatively

A matched pair fixes case, repeat, target, reported model and comparison group. Missing verification, a guard-only check, provider failure, verifier timeout, mismatched protection digests, duplicate identities and a contaminated control prevent a scored comparison. A tampered treatment counts as failure. Missing token measurements disable cost-only comparisons.

`statistics` reports wins, losses and ties against control. `discordant_repeats` counts repetitions whose pair of pass indicators differs from the first for that case and recipient. The two-sided sign test uses one net vote per distinct case fingerprint, excluding ties. It assumes independent cases with equiprobable signs under the null. Repeated runs and extra recipients do not increase the number of cases. A content fingerprint cannot establish statistical independence. Group related tasks and forks before running a study.

Rule labels describe the sample. For `--verify-engrams`, the conservative first implementation requires a declared decision commit, protected tests, one target, at least two trials, complete pairs, no mixed wins and losses, and a sign-test probability at most 0.05 divided by the candidate count before a durable change. An exact source hash overlap disqualifies a lesson. The ledger rechecks its revision and dependencies under lock before updating. Inspect `durable_update` and `summary.durable_updates`. This policy cannot certify transfer to other runtimes or detect all forms of overlap.

The [recursion guard](../src/hook.rs) stays active for child consultations. These experiments measure supplied context. Whether native hooks deliver reminders in time, particularly Antigravity’s queued delivery, requires a separate test. Paid experiments remain opt-in.

## Learning integrity and observation

The [second-wave plan](../immortalise/2026-12-13-learning-integrity-and-diagnostic-transfer.md) records the six original failures and the limits of the study. Run the local checks from the repository root with the existing Rust dependencies cached.

```sh
cargo test --offline --locked --test cli experience::
cargo build --offline --locked --bin constant
python3 -B tests/fixtures/diagnostics/history.py
```

The [historical runner](fixtures/diagnostics/history.py) requires Git history, Cargo, tar and Python 3. It builds seven revisions from separate Git archives in fresh temporary target directories, then exercises real CLI binaries with synthetic input and separate disposable homes. No account or model is required. It compares measurements against an [independent reference file](fixtures/diagnostics/history-expected.json). The first four rows test historical revisions. The last two use the local debug build as the second endpoint.

| Diagnostic | Earlier observation | Later observation |
|---|---|---|
| `storage` | `64ebfd5` indexed four chapters of one conversation | `af733bc` indexed one |
| `discovery` | `16aab68` listed three sessions including two sidecars | `dafbda6` listed the one primary session |
| `anchor` | `d6a2c70` fired a reminder on a read | `9ae7a4c` stayed silent |
| `monorepo` | `d6a2c70` retained two pending edits after a successful package build event | `9ae7a4c` reset the counter |
| `freshness` | `63ecd88` returned one sealed turn while the source had four, without reporting freshness | The working build reports `changed` and preserves the original chapter |
| `attribution` | `63ecd88` minted a lesson when `cargo test parser` passed after `cargo test retry` failed | The working build leaves the original failure unresolved |

These results measure software behaviour. They do not measure cross-model transfer, elapsed-time improvements or a reduction in real developers’ mistakes.

### Inspect a particular episode

```sh
constant engrams episodes cobalt-37 ch04 --json
constant engrams diagnostics --json
constant engrams diagnostics retry --facts '{"transport_attempts":2,"budget":2}' --json
```

`constant_engrams` exposes the same three actions through MCP. Use `episodes` with a handle and optional numeric chapter, `diagnostics` with an optional ID and facts, or `observations` with an optional limit. Episode inspection reads the sealed record in the workspace and derives the evidence without minting another chapter. Event numbers refer to the 1-based sealed IR. The sequence in the record envelope preserves the original call order even when the IR places tool results beside their calls.

- **L0 observation.** A check failed. The inspector distinguishes unmatched selectors, failed or irrelevant edits, overlapping invocations, missing coverage, zero tests and contradictory results. Older archives without timing information cannot prove order. Repeated failures and overlapping edits can yield explicitly qualified warnings.
- **L1 association.** A reported successful edit to a related artifact followed the failure, and the same check subsequently passed. The check fingerprint includes the full command, selectors, directory and recorded execution options. A new user goal ends the pending episode. Compound commands and opaque or redacted inputs can remain unclassified. Named failures require matching passing names. The inspector records aggregate counts and bounded test-name digests when available. A reported before/after hash belongs to the tool result. Missing historical hashes stay unknown.
- **L2 hypothesis.** Each curated diagnostic identifies two explanations, a check, its applicability and its exception. The returned status refers to the first explanation under caller-supplied facts. No shell command is accepted as a diagnostic. The [constructed inputs](fixtures/diagnostics/inputs.json) and [separate expected decisions](fixtures/diagnostics/oracle.json) cover original, reversed, restored and incomplete contexts, plus scope and withdrawal controls across all seven cards. This checks the decision logic. Real transfer still needs held-out tasks.
- **L3 and L4** require independent intervention evidence and held-out transfer respectively. Neither the harvester nor a reminder receipt establishes either level.

For local reminders, Constant checks the current file and a digest of selected root manifests and lockfiles at harvest. This is a present-day delivery check. Missing data in the original history cannot be backfilled from the current checkout. The task hint distinguishes inspection, change and migration when a prompt makes that clear. A recognized mismatch suppresses a reminder. Earlier two-token repair assertions remain available for audit but are ineligible for reminders.

### Measure reminder delivery locally

Observation is a global user preference. Repository policy cannot opt in. The following commands change it deliberately.

```sh
constant policy --observe shadow --json
constant engrams observations --json
constant policy --observe audit --json
constant policy --observe off --json
```

`shadow` records what would be selected and keeps its own deduplication list. It sends no new file reminders. Other protections and lifecycle hooks still operate. `audit` observes normal reminders. The mode defaults to `off`. Changing this policy does not install hooks. The observer never starts a verifier, another agent or a network service.

The observer retains the newest 256 receipts per repository in private, atomically replaced `~/.constant/hook-state/observations-*.json` files. A file lock serializes updates. Disabling observation stops new collection. Purging a source handle prunes dependent receipts. Records use hashes and categorical fields instead of raw prompts, tool input, file contents and command output. Digests can still correlate repeated activity. Treat them as private.

An emitted hook message is evidence of transport only. Antigravity can queue a reminder and later drop it after an incompatible change or withdrawal. A matching check after emission requires an observable subsequent call. For edits, the before/after hashes require a bounded in-repository file and a matching tool ID. Unknowns remain null. Neither delivery nor proximity establishes causation.

An independent evaluator may supply a JSON array to `constant engrams observations --outcomes FILE --json` or the MCP `outcomes` field. Each entry requires `observation_id`, `artifact_sha256` (the measured post-edit digest), `verifier_sha256` (64 hexadecimal characters), `exit_code`, `timed_out` and `tampered`. The read-only join rejects unknown, duplicate and mismatched identities. Timeouts, tampering and unavailable checks remain unscored. The result is explicitly caller-supplied. It is neither authenticated nor written back to the ledger, and it cannot change a lesson.
