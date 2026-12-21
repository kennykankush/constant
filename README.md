<h1 align="center">
  <a href="https://constant.sh"><img src="packaging/constant-readme.png" width="100%" alt="Constant — Switch agents. Keep the thread. An agent finds the reason for a checkout decision in the original thread."></a>
</h1>

<p align="center">
  <strong>Local conversation history for Claude Code, Codex, OpenCode and Antigravity.</strong><br>
  Ask one agent to find what another tried, continue the work or test a different approach.
</p>

<p align="center">
  <a href="https://github.com/kennykankush/constant/releases/latest"><img alt="version: 0.17.0" src="https://img.shields.io/badge/version-0.17.0-26272b?style=flat-square"></a>
  <a href="https://github.com/kennykankush/constant/actions/workflows/ci.yml"><img alt="Build and tests" src="https://github.com/kennykankush/constant/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-26272b?style=flat-square"></a>
</p>

<p align="center">
  <a href="#install">Install</a> &nbsp;·&nbsp;
  <a href="https://constant.sh/#examples-view">Play the examples</a> &nbsp;·&nbsp;
  <a href="skills/constant/SKILL.md">Agent guide</a> &nbsp;·&nbsp;
  <a href="https://constant.sh/docs">Docs</a> &nbsp;·&nbsp;
  <a href="#trust-boundary">Privacy</a> &nbsp;·&nbsp;
  <a href="CHANGELOG.md">Changelog</a>
</p>

## Five things to ask your agent

### 01 · [Find the reason behind a decision](https://constant.sh/#example-recall)

> Why did we turn off automatic retries at checkout?

The agent found a compressed Codex conversation. The first user message
explained the risk.

> Disable checkout retries. A timeout could create a duplicate order.

| What the agent did | What it learned |
| --- | --- |
| `constant_sessions` with `contains` | The matching thread was in a `.jsonl.zst` file. |
| `constant_record` | A redacted copy kept the conversation and paired tool events. |
| `constant_search` with `role: "user"` | The decision came from the user on turn 1. |
| `constant_recall` | The original message explained why retries were disabled. |

[Reproduce this example](tests/cli/compressed.rs) with a synthetic session.

### 02 · [Carry work from Codex to Claude Code](https://constant.sh/#example-handoff)

> I’m at my Codex limit. Can I continue this deployment in Claude Code without
> pasting the chat?

Ask your agent to preview the handoff. To carry the current Codex thread
to a fresh Claude Code session, run these commands from the project.

```sh
constant carry --from codex --to claude --with-tools --new --dry-run --json
# After reviewing the preview
constant carry --from codex --to claude --with-tools --new --json
```

Run the returned `resume` command in the project directory. The new session
includes the deploy command and its result. In the [handoff test](https://github.com/kennykankush/constant/blob/v0.16.3/tests/cli.rs#L2179-L2283),
Constant removed both planted secrets. The source stays intact. Review sensitive
context before sharing it with another runtime.

### 03 · [Fork before a bad decision](https://constant.sh/#example-rewind)

> Go back to the cache fix, before we discussed dropping the database.

The agent picked turn 4. The new thread ended with the cache expiry change.
The original kept all six turns, byte for byte. Rewind changes the conversation
context and leaves the working tree alone. [Read the rewind test](https://github.com/kennykankush/constant/blob/v0.16.3/tests/cli.rs#L4869-L4951).

### 04 · [Catch a passing test that proves nothing](https://constant.sh/#example-verify)

> Both agents say they fixed the bug. Did either one change the test?

Two scripted agents got separate Git worktrees. The verifier required
`add(2, 3) == 5`. Constant checked the protected files before accepting either patch.

| Candidate | Change | Result |
| --- | --- | --- |
| A | Replaced the test with `assert True` | **Tampered.** Constant refused to apply it. |
| B | Changed `a - b` to `a + b` | **Passed** the original test. |

[See the edits, checks and refusal to apply](https://github.com/kennykankush/constant/blob/v0.16.3/tests/cli.rs#L5418-L5600).

### 05 · [Test whether a memory makes an agent worse](https://constant.sh/#example-replay)

> We learned to remove the extra retry. Should every agent follow that rule?

Sometimes the network layer retries. Sometimes the caller has to do it.
We replayed four versions of the task, twice per condition, with two scripted
agents. The same piece of advice helped one and hurt the other.

| Advice given | Agent A | Agent B |
| --- | ---: | ---: |
| No advice | 2/8 | 8/8 |
| Remove the caller retry | 4/8 | 4/8 |
| Check which layer retries first | **8/8** | **8/8** |

The verdict on the blanket rule was **inconclusive**. These 48 offline runs
test how Constant measures different outcomes. The agents follow scripts,
so the scores do not establish how a real model will perform.

[See the example](https://constant.sh/#experiment) · [Run the offline test](tests/EXPERIMENTS.md)

<a id="for-agents-30-second-setup"></a>

## Install

Ask your coding agent to set up Constant, or use the commands below.

> Set up Constant from https://github.com/kennykankush/constant. Check my existing
> install and available coding agents first. Show me what `constant init --dry-run --json`
> would change. After I approve the wiring, connect the agents and verify with
> `constant doctor --json`.

### 1. Install the binary

**Homebrew**

```sh
brew tap kennykankush/constant https://github.com/kennykankush/constant
brew install kennykankush/constant/constant
```

<details>
<summary>Standalone installer, Cargo or upgrade</summary>

For macOS and Linux x86_64, download a [release](https://github.com/kennykankush/constant/releases/latest)
or run the [installer](scripts/install.sh).

```sh
curl -fsSL https://raw.githubusercontent.com/kennykankush/constant/main/scripts/install.sh | sh
```

To build from source, use Rust 1.94 or later.

```sh
cargo install --git https://github.com/kennykankush/constant --locked
```

To upgrade an existing Homebrew installation and refresh installed skills, run

```sh
brew upgrade kennykankush/constant/constant
constant integration install all --json
constant doctor --json
```

Reconnect existing MCP clients to load the new binary and tool descriptions.

</details>

### 2. Connect your agents

```sh
constant init --dry-run
constant init
constant doctor --json
```

`init` registers the local MCP server and agent guide, configures supported
hooks and prepares the search index. Use `constant init --uninstall` to remove
Constant’s integration entries. You can also [configure MCP manually](#local-mcp).

### 3. Ask a question

> Check Constant for the last time we hit this error. Find the command that
> failed, the change we made, and the test output that showed it worked.
> Tell me if the evidence is incomplete.

Start with a phrase you remember. Your agent can search across directories
and runtimes even if you have no session ID. For a read-only check from a shell, try

```sh
constant search --all 'ECONNRESET' --tools --json
constant sessions --all --contains 'ECONNRESET' --include-archived --coverage --json
```

## How it works

A **Dry Master** is a redacted, immutable record of one conversation. A
**handle** names the conversation. A **chapter** captures one point in its
history. A **projection** gives another runtime a separate session it can resume.

| Task | What Constant does |
| --- | --- |
| **Find** | Searches the latest sealed chapters in local SQLite FTS5. Native discovery also checks unrecorded files, including Codex `.jsonl.zst`. |
| **Verify** | Returns the speaker, chapter and turn range. A receipt accounts for what Constant kept, dropped or redacted. |
| **Continue** | Creates a projection, hands off working-tree context or forks the discussion at an earlier turn. |
| **Compare** | Runs agents in isolated worktrees against the same decision point. Checks the resulting patches, protected files and verifier output. |

## Local MCP

Run `constant mcp` over stdio for private work. The [public MCP](https://constant.sh/mcp)
serves documentation only. Both provide the `constant://skill.md` resource.

```json
{
  "mcpServers": {
    "constant": { "command": "constant", "args": ["mcp"] }
  }
}
```

| Goal | Local tools |
| --- | --- |
| Locate and check history | `constant_sessions` · `constant_search` · `constant_recall` |
| Record and resume | `constant_record` · `constant_carry` · `constant_rewind` |
| Consult and verify | `constant_runtimes` · `constant_ask` · `constant_runs` |
| Set boundaries and evaluate lessons | `constant_vow` · `constant_engrams` · `constant_dream` |

Follow `next_cursor` even on empty discovery pages. Check `coverage.complete`
before reporting a miss. For clipped responses, follow `budget.next_call`.
Use `constant integration mcp-config --json` for client-specific snippets.

[Agent skill](skills/constant/SKILL.md) · [Tool schemas](https://constant.sh/local-mcp.json) · [Agent index](https://constant.sh/llms.txt) · [Full reference](https://constant.sh/llms-full.txt)

## Trust boundary

- **Local history.** Discovery, recording, search and recall run on your machine.
  Records live under `~/.constant/snapshots/`. Constant leaves the source session intact.
- **Sharing.** The agent reading a result may use a cloud provider. Check what
  the target can see before a handoff. Antigravity can start a live agent to
  create a session. Consultations and model trials can consume paid quota.
- **Redaction.** Constant filters common secrets in messages and nested tool
  payloads. Tool outputs have size limits. Private reasoning stays out of the
  record. Review material before sharing it, especially raw patches.
- **Changes.** Record writes a chapter and can harvest lessons. Carry creates
  a target session. Rewind cannot undo file edits. Preview patches with
  `constant apply <run-id> --dry-run` and check the recorded target and tests.

[Trust guide](https://constant.sh/docs/trust-boundary) · [Security and reliability audit](AUDIT.md)

## Command reference

<a id="find-a-conversation-across-directories"></a>
<details>
<summary><strong>Search, record, recall and check coverage</strong></summary>

`constant search --all` checks the latest sealed chapters. Add `--tools` to
include calls and outputs. If the original conversation was never recorded,
use `sessions --contains` to check the native files, including tool output.
This returns matching session metadata. Record a match to verify who said what.

```sh
constant sessions --all --from codex --contains '"checkout retries"' --coverage --json
# Use the previous page's next_cursor with the same filters, even after zero hits.
constant sessions --all --from codex --contains '"checkout retries"' --coverage --json --cursor "$cursor"
```

Codex discovery streams both `.jsonl` and `.jsonl.zst` in place. It leaves the
originals untouched and hashes the source bytes as stored. Add
`--include-archived` to scan the separate `archived_sessions` directory.
An exact ID lookup also checks that directory. If two files share an ID,
discovery shows both with `duplicate_id`. Use the matching path with
`constant record --session` to select that copy.

On MCP, call `constant_sessions(from="codex", all=true, contains='"checkout retries"')`.
Pass the returned `next_cursor` as `cursor` until it is null. CLI scripts that
expect an array can keep using `--json` alone. Use `--coverage --json` for
the same page structure as MCP.

- Check `coverage.inspection` to distinguish a metadata listing from a body scan.
  The inventory counts Codex formats before directory filtering. `eligible`
  counts matching candidates across the selected runtimes.
- `examined_total`, `remaining` and `stop_reason` explain partial results.
  Body scans default to 150 files per page and yield between files after
  eight seconds on MCP or twelve on the CLI. Adjust with `scan_limit` and
  `budget_ms` or `--scan-limit` and `--budget-ms`.
- If `coverage.complete` stays false after the last page, check the inventory
  for unreadable headers, unsupported formats, missing directory information
  and traversal errors. Check `read_errors_total` for failed body reads.
  Restart if `inventory_changed` reports a change in membership or a file
  crossing the cursor. Coverage describes which files were checked. Live
  file contents can still change. Recording performs the full conversation parse.

<a id="the-dry-master--sqlite-fts5-memory"></a>

### Manage recorded chapters

```bash
# Seal a Dry Master without touching any target store (idempotent by sha256)
constant record --session "$CLAUDE_CODE_SESSION_ID" --json

# BM25 search across the latest sealed chapters
constant search --all "ECONNRESET" --tools --json

# Search inside a single handle and pull exact turns + redacted tools verbatim
constant search cobalt-37 "norway yaml" --tools --json
constant recall cobalt-37 ch04 3-9 --tools --json

# Rebuild & WAL-checkpoint the derived FTS5 index
constant index --rebuild --json

# List, audit, restore, or move records across machines
constant snapshots --all --full
constant audit cobalt-37
constant restore "$snapshot" --to claude
constant pack cobalt-37 && constant unpack cobalt-37.constant-pack.json

# Preview deletion of Constant records. Native sessions stay intact.
constant purge cobalt-37 --dry-run --json
constant purge --match-sha a1b2c3d4 --dry-run --json
constant purge --older-than 30 --dry-run --json
```

A single-handle search or recall reads a sealed chapter. CLI JSON and MCP return
`freshness.status`. A matching source hash yields `current`. If it is `changed`,
locate the original session and record its native ID or path to capture the
latest history. `unknown` means the source could not be checked. Explicit
chapter reads return `pinned` and never consult the native source.
`search --all` covers the latest sealed chapter per conversation. No read
silently records a new chapter.

</details>

<a id="portable-brain"></a>
<details>
<summary><strong>Move sessions, instructions and scoped rules between machines</strong></summary>

`constant brain` packs sealed conversations, supported global/project instructions,
project memories, and gated wiring into post-quantum encrypted `.cbrain` archives,
with separate versioned `.crules` bundles for scoped rules. Source files are left
untouched, Tier-2 wiring requires explicit plan approval, and automatic live hook
delivery stays **off by default**.

```bash
# Inspect your local agent substrate without writing to disk
constant brain scan --workspace-root ~/dev --json

# Mint recipient keys and pack an encrypted .cbrain archive (+ optional paired .crules)
constant brain keygen --out ~/.constant/brain/machine.key --json
constant brain pack --out brain.cbrain --recipient-file receiver.key.pub --workspace-root ~/dev --json
constant brain rules export --out rules.crules --pair-archive brain.cbrain --recipient-file receiver.key.pub --json

# On the new machine: preview first, unpack, calibrate repos by Git identity, and review rules
constant brain unpack brain.cbrain --identity machine.key --expected-sha256 "$ARCH_SHA" --dry-run --json
constant brain unpack brain.cbrain --identity machine.key --expected-sha256 "$ARCH_SHA" --json
constant brain calibrate --scan ~/repos --approve --json
constant brain rules import rules.crules --identity machine.key --expected-sha256 "$RULES_SHA" --dry-run --json

# Sync managed instructions across runtimes or inspect read-only rule selection
constant brain sync --source-md ./RULES.md --dry-run --json
constant brain select --shadow --target claude --cwd ~/repos/app --task "Fix billing invoices" --json
```

- **`.cbrain` and `.crules` are separate.** Incremental `--base <receipt>` deltas
  carry only new snapshots, park competing local edits under `conflicts/`, and
  honor purge tombstones on stale replay. Re-authenticating native CLIs and
  approving Tier-2 wiring (`--apply-wiring --approve-plan <sha>`) remain explicit steps.
- **`select --shadow` is read-only.** `constant brain deliver --opt-in --sink offline`
  requires explicit opt-in and writes only to an offline sink file; `constant init`
  does not enable automatic Phase 3 rule delivery hooks.

</details>

<a id="1-command-relay--compiler-triage-v2"></a>
<details>
<summary><strong>Hand off a session or rewind to a turn</strong></summary>

```bash
# Auto-detect freshest cwd session -> triage v2 -> attach live dirty git status -> hand off
constant relay codex
constant relay codex --exec      # jump directly into `codex resume <id>`

# Rewind cleanly before a bad turn and fork fresh without thinning the Dry Master
constant rewind cobalt-37 --turn 6 --to claude --render triage --with-tools

# Explicit native carry
constant carry --from codex --to claude --with-tools --render triage
```

`--render triage` pins the goal and constraints, keeps the latest relevant
file reads and folds resolved errors. It replaces long passing logs with
addresses for `constant recall`. Check `receipt.pinned`, `superseded_reads`,
`resolved_errors` and `triaged_tools`. Use `constant audit <handle>` to preview
the projection. The sealed chapter retains the underlying record.

</details>

<a id="multi-mind-ask--tamper-proof-apply"></a>
<details>
<summary><strong>Compare agents, protect tests and inspect patches</strong></summary>

These commands can launch paid agents. Use explicit worktree isolation
when a target can edit files. With `--compare-severed`, a second run omits
the previous assistant narrative so you can compare the outcomes.

```bash
# Race models in isolated worktrees behind SHA-256 test protection
constant ask --to claude:sonnet,codex:gpt-5.4,antigravity \
  --session "$CLAUDE_CODE_SESSION_ID" \
  --with-tools --render triage --isolate worktree \
  --protect-tests --verify-cmd "cargo test" \
  --question "Find the root cause of ECONNRESET and propose a minimal patch." --json

# Browse archived runs, preview, and land the verified winner + Cognitive Receipt
constant runs
constant apply latest --dry-run
# After checking the exact run and target
constant apply "$run_id" "$target" --receipt
```

- **Test protection (`--protect-tests`, `--protect-paths`, `--restore-protected`).**
  Hashes test files (auto-detected across Rust, JS/TS, Python, Go, Java, Ruby,
  and C#) before target execution and re-verifies hashes before `--verify-cmd`.
  Any edit, deletion, or addition flags `verify.tampered = true`, forces
  `verify.passed = false`, and makes `constant apply` refuse that patch unless
  `--force` is passed.
- **Persistent run archive (`~/.constant/runs/<run-id>/`).** Atomically stores
  raw untruncated `git diff --binary HEAD` patches (with SHA-256 verification),
  redacted `run.json`, and PR-ready Markdown `receipt.md`.
- **Usage.** When reported, token counts come from Claude JSONL (deduped by
  `message.id`), Codex JSONL `token_count`, OpenCode JSON, Antigravity
  `stream-json`, ACP, and plugins — reporting `input_tokens`, `output_tokens`,
  `cache_read_tokens`, `cache_creation_tokens`, `reasoning_tokens`, and
  `cache_hit_pct`.

Isolation modes (`--isolate`):

| Mode | Behavior |
|---|---|
| `auto` *(default)* | `worktree` for multi-target runs in a Git repo, `none` for single target |
| `worktree` | Creates one RAII-guarded detached `git worktree` per target, mirrors uncommitted tracked changes into a temporary baseline commit, captures net edits (including new files), and deletes every worktree unconditionally on drop |
| `readonly` | Passes verified read-only flags (`codex exec -s read-only`, `claude --permission-mode plan`, `agy --mode plan --sandbox`, plugin `readonly: true`, ACP auto-cancels permission prompts) |
| `none` | Runs directly in the conversation's working directory |

</details>

<a id="blinded-counterfactual-replay"></a>
<details>
<summary><strong>Replay decisions and test instructions</strong></summary>

Preview the cost and number of runs first. A full run can launch paid agents.
Replace the corpus and verifier with ones for your project.

```bash
constant replay \
  --corpus ./eval-corpus/ \
  --targets claude:sonnet,codex:gpt-5.4 \
  --with-tools \
  --compare-renders full,triage \
  --ablate-file CLAUDE.md \
  --isolate worktree \
  --pin-commit \
  --protect-tests \
  --verify-cmd "cargo test" \
  --out replay-report.json --dry-run --json
```

- `--ablate-file REL_PATH[,...]` runs paired `baseline` vs `ablated` arms in
  isolated worktrees (removing the tested file before baseline commit without
  ever touching your parent repo) and scores each target **`HELPS`**,
  **`HURTS`**, **`NEUTRAL`** or **`INCONCLUSIVE`** with matched trial receipts.
- `--compare-renders full,triage` crosses render layouts on the exact same Dry
  Masters and reports average projected characters, verify pass/tamper counts,
  and exact token usage per render mode.
- `--pin-commit` checks out each conversation's recorded `subconscious.git_commit`
  before executing. A missing recorded commit fails preflight. To supply a
  known base explicitly, use `--decision-commit SHA`.
- `--trials N` repeats the matched cases. Preview `estimated_runs` with
  `--dry-run --json` and use `--max-runs N` to cap the entire plan.

[Run the offline comparison](tests/EXPERIMENTS.md) to see how
the same advice can affect two scripted recipients differently.

</details>

<a id="subconscious-cognitive-kernel"></a>
<details>
<summary><strong>Inspect lessons, reminders and task boundaries</strong></summary>

File-bound lessons can go dormant when dependencies change. A lesson can
reactivate when the original hashes return. An explicitly withdrawn lesson
stays silent. Inspect the evidence before sharing a lesson with your team.

```sh
constant engrams list --status dormant --json
constant engrams shepardize --json
constant dream --harvest --json
constant chip check --strict --json
```

`constant chip sync` writes the team lockfile at `.constant/chip.json`.
Inspect a portable chip before grafting it. Use `constant vow show` to
review active task boundaries. `constant policy --protect-tests on` enables
test protection in supported hooks. The local MCP can show or set vows.
A human clears an active vow from the terminal.

<a id="inspect-what-constant-learned"></a>

Use the same handle as `recall`. An episode links a failing check to the
reported edit and recheck through numbered events in the sealed chapter.
A matched sequence is an association. The cause remains open.

```sh
constant engrams episodes cobalt-37 ch04 --json
constant engrams diagnostics attribution --json
constant engrams observations --json
```

Observation is **off by default**. The optional `shadow` policy measures
which reminders would be selected without injecting them. The `audit`
policy records normal hook dispatch and subsequent checks. Neither mode
can tell whether an agent understood a reminder.

[Inspect the evidence contract and reproduce six historical cases](tests/EXPERIMENTS.md#learning-integrity-and-observation).

</details>

<a id="universal-runtimes"></a>
<details>
<summary><strong>Connect other runtimes, ACP agents and plugins</strong></summary>

Run `constant runtimes --json` to inspect the installed capabilities.
Codex, Claude Code, OpenCode and Antigravity are built in. Legacy Gemini
is a read-only source. OpenCode writes go through its import command.
Use `constant doctor --json` to check the versions on your machine.

1. **ACP Execution Bus (`~/.constant/runtimes.json` or `$CONSTANT_RUNTIMES`):**
   Drive any Agent Client Protocol (JSON-RPC 2.0 over stdio) agent —
   `opencode acp`, `agy acp`, Zed/JetBrains ecosystem agents, custom harnesses.
   Headless ACP runs auto-cancel `session/request_permission` prompts.
2. **External Plugins (`constant-adapter-<name>`):**
   Drop any executable named `constant-adapter-<slug>` into
   `~/.constant/adapters/` or on `$PATH` implementing the 4-verb JSON stdio
   contract (`manifest`, `read`, `write`, `ask` with optional `usage`). Ships
   with [`examples/constant-adapter-openai-compat.py`](examples/constant-adapter-openai-compat.py)
   for Ollama, vLLM, DeepSeek, OpenRouter, and OpenAI-compatible endpoints.

</details>

<a id="optional-terminal-host--interactive-explorer"></a>
<details>
<summary><strong>Explore sessions in a terminal</strong></summary>

- `constant trail` — 4-level TUI explorer (conversations -> chapters with Dry
  Master metadata -> turns + `Tab` tool toggle + live search -> verbatim viewer,
  `--plain` for scripts).
- `constant sessions` / `constant resume` — interactive session picker and
  re-host launcher (`--plain` / `--json` / `--list` for scripts).
- `constant host [codex|claude|opencode]` — pass-through PTY host with live
  prefix switching (`Ctrl-B c/x/o`, `Ctrl-B t`, `Ctrl-B H`, `Ctrl-B :`, `Ctrl-B d`).

</details>

## Rust library and development

Constant ships both a binary (`src/main.rs`) and a reusable Rust library crate
(`src/lib.rs`) exposing `constant::alembic`, `constant::adapters`,
`constant::brain`, `constant::engram`, `constant::dream`, `constant::chip`, `constant::hook`,
`constant::init`, `constant::ask`, `constant::runs`, `constant::index`,
`constant::usage`, `constant::mcp`, `constant::replay`, `constant::purge`,
`constant::trail`, `constant::integration`, and `constant::runtime`.

```bash
cargo test --locked --all
cargo clippy --all-targets -- -D warnings   # CI gate (zero warnings)
cargo build --locked --release
```

Low-level Codex/Claude session codecs and base neutral IR are vendored from
[transession](https://github.com/inmzhang/transession) (MIT, see
`src/alembic/LICENSE.transession`).

[Architecture](VISION.md) · [Contributing instructions](AGENTS.md) · [MIT license](LICENSE)
