# How Constant decides where to resume work

The [Dry Master](../../VISION.md) preserves the conversation. The destination owns its files, approval policy and choice of checkout. An import can recover the correct words and still open the wrong working directory.

## What identifies a project?

Carry the origin, Git object format, complete root history and position inside the checkout as separate facts. The first three identify a candidate. The subdirectory tells the runtime where to start *after* local approval.

- [Capture](capture.rs) and [hooks](../hook.rs) use the same [location lookup](bindings.rs). Live recording can use the current checkout. Historical sync must leave an unknown historical identity unknown.
- An unresolved SSH alias produces a provisional digest. Only a local alias mapping and a matching approved checkout can resolve it. Host comparisons ignore case. Repository paths retain case.
- [Calibration](calibrate.rs) can find a conversation even when the project has no separate memory file. An unfiltered scan considers surviving imported snapshots with matching digests. A peer-filtered scan stays within that peer's pending manifests. Multiple matching clones require an explicit choice.
- [Restore](../lib.rs) uses the [selected volume's trail evidence](../trail.rs). A missing or invalid subdirectory falls back to the approved root. When the project cannot be verified, restore can fall back to the caller's directory. Check the reported working directory before resuming work.

## When can recovery relinquish a file?

An interrupted change can leave two legitimate versions. Keep enough information to distinguish the original, the attempted replacement and an independent edit.

1. A [journal entry](../alembic/mod.rs) must match its originating operation. A rescue record must agree on the target, quarantine path, original digest and source identity.
2. [Reserve space](../alembic/quarantine_budget.rs) before changing ownership. Each unfinished operation owes its remaining transitions. Before a new unlink intent, account for a possible late edit. The bound covers one rescue entry. Further retries still require capacity.
3. [File recovery](archive.rs) verifies the bytes on an open descriptor. If the last name disappears during orphan recovery, retain the verified descriptor for republication. Deleting another file requires a verified published copy.
4. A newly compacted journal needs a body and a single seal. The installed journal can acquire subsequent ordinary entries. A staging header alone cannot establish that installation completed.

If a crash interrupts an edit before any durable association exists, automatic recovery may stop with both copies preserved. Keep the evidence for reconciliation. On non-Unix platforms, compaction is disabled and an existing compaction sibling requires intervention.

## Working hypotheses

- **Portability.** A recorded conversation should resume in the same project subdirectory after a change of username, checkout name or Git transport. Missing history or ambiguous roots limit this claim.
- **Search cost.** Repeatedly parsing the trail for each conversation dominates refresh time as the number of conversations grows. Grouping rows once removes that repeated work. Reading and verifying snapshot bytes still costs time proportional to the data read.
- **Continuity.** A resumed thread can expose earlier decisions in order. Whether a fresh agent retrieves a relevant correction, ignores a revoked preference and respects project boundaries remains an independent question. No model behavior follows from successful file transfer alone.
