# Constant: Autonomic Nervous System Architecture & Reputation Shift (Dec 2026 Scour Freeze)

- **Date:** 2026-12-05
- **Status:** Immortalised (Research Freeze + Pre-Build Spec + Reputation Analysis)
- **Scope / Baseline:** `/Users/hamulia/dev/constant` (`main` @ `1d1c5bc`, `v0.13.0` released; `https://constant.sh` @ `339b3da`, Level-4 `Agent-Integrated` verified 11/11)
- **Method & Sources:** 3 live X API v2 sweeps (73 posts, Nov 28 – Dec 4, 2026) + 3 live web search sweeps (`PreCompact`/`PostToolUse`/`Stop`/Skills over MCP; Agent-first CLI/AX/progressive disclosure; cross-model verification & doom-loop auto-escalation) + local `VISION.md` & `v0.13.0` module inspection
- **Author / Harness:** Hadi (`hamulia`) + Antigravity (`agy`)

---

## 1. Verbatim User Rulings & Core Pivot

> *"i want this to be number 1 package for AGENT COGNITION this will the grandstar!!! we have to solve agent cognition i want this to be agent congition FRONTIER DEVELOPEMET TOOL"*

> *"whats stopping constant from being magical tho? i want it to feel incredibily magical, the kind that goes to developers from frontier labs 'i should have built this!'"*

> *"exactly but u have to understand, this is for agents to use, not raraely fro human in a sense tho? coz humans dont type commands anymore thats why it needs to feel maximum magical for humans and agents ... how to make this much more magical for agents and huamn and realize the 10000x potential in this constant vision that makes developers even elon musk go i should have built this"*

> *"immortalise yes — but what does this scope change in terms of our reputation of constant"*

> *"but remember agents are going to use these no? is this geared towards agents as well? development agentic tools are going to be the nex thting no"*

### Locked Strategic Thesis: The Dual-Half Agentic Dev Tool

Constant must transition from **a CLI tool a human remembers to invoke** into a **Dual-Half Agent-Native Cognition Kernel** built *for* coding agents as the primary software developers:

- **Half 1 — Passive / Autonomic Nervous System (The Cerebellum, via lifecycle hooks):** involuntary, `$0`-cost survival reflexes acting *for* every agent automatically — compaction immunity (`PreCompact` + `SessionStart[compact]`), fail-closed live test-tamper blocking (`PreToolUse`), and deterministic doom-loop circuit breaking (`PostToolUseFailure` + `Stop`) that feeds ready-to-invoke recovery tool calls directly back into the agent.
- **Half 2 — Active / Metacognitive Prefrontal Cortex (Wielded *by* the Agent via `constant mcp` & `--json` CLI):** first-class cognitive dev tools an autonomous agent invokes deliberately while engineering — cross-runtime SQLite FTS5 episodic recall (`constant_search` + `constant_recall`), independent rival-model worktree verification (`constant_ask`), self-checkpointing & trajectory rewind (`constant_rewind`), run/receipt verification (`constant_runs`), and zero-human-hands self-bootstrapping (`constant init --json` + `constant doctor --json`) — all under strict **`<= 4,000`-char default response budgets** and **self-recovering structured AX error contracts** (`{ error, code, recovery_action, example_call }`).
- **For humans:** zero daily commands to remember after a single install (`constant init`), paired with two ambient proof artifacts (PR Cognitive Receipts including `blocked_tamper_attempts`, and passive context-hygiene alerts).
- **One-line north star:** *"Hands = Bash/Git/LSP. Eyes = Browser/Docs MCPs. Autonomic Reflexes + Prefrontal Cortex = Constant. Install once — every coding agent gains compaction immunity, tamper-locked tests, doom-loop circuit breaking, cross-agent FTS5 memory, and cryptographic proof of how every fix was verified."*

---

## 2. Reality Checks & Falsifications (Negative Knowledge — Do Not Re-Propose)

| Prior Assumption / Claim | Verdict | Primary Evidence (Nov–Dec 2026) | Implication for Constant |
|---|---|---|---|
| Making 2-word human CLI shortcuts (`constant race`, `constant ablate`) is what unlocks "magic." | **FALSIFIED / OUTDATED** | Live X builders (`@avive` `peer-channel`, Dec 1; `@EthanLinAI` `cc-switch` at 158K stars, Dec 1; `@carelessdept` Dec 3–4) show humans refuse to type extra CLI commands or hand-edit configs across harnesses. | Keep CLI verbs as clean plumbing for agents/CI, but put the *magic* inside lifecycle hooks + 1-command `constant init`. |
| `CLAUDE.md` / `AGENTS.md` prompt instructions reliably prevent test cheating or bad edits. | **FALSIFIED** | `@vishwanath_tns` (Nov 29), `@YH31377807` (Dec 2), `@carelessdept` (Dec 3–4), `@MindGamesLabs` (Nov 30): *"Prompts are hope; after 40 turns prompts slip. Hooks run every single time."* `@joeyaxiz` (Nov 29): across 4 local benchmarks, an unguarded harness—not the model—caused faked green tests. | Enforce invariants at the hook/OS boundary (`PreToolUse` exit `2` + `onFailure: "block"`), never as polite prompt rules. |
| "MCP is dead solely because of upfront tool-schema bloat." | **OVERSIMPLIFIED (2025 vs 2026)** | `@_junaidkhalid1` (Nov 29): Claude Code now defers MCP tools by default; Cursor cut MCP-run tokens `46.9%` via on-demand lookup; OpenAI Responses API added `defer_loading: true` on `gpt-5.4+`. **In 2026, fat tool results are the bigger killer** (`~40%` of prompt tokens in a 2,000+ run study; single GitHub release payload = `42,182 chars / ~20,400 tokens`). | Ship lean MCP + **Skills over MCP** (beta in Claude Code `v2.1.332`) AND enforce a strict **`<= 4,000`-char output budget** with `constant_recall` pagination pointers + `fields` scoping. |
| `PostToolUse` sees all tool outcomes, and `PreToolUse` hooks fail safely if a script errors. | **WRONG (CRITICAL SECURITY TRAP)** | `@dnlpearce` (Nov 28 & Dec 3): (1) `PostToolUse` fires **only on success** — failures fire `PostToolUseFailure`. (2) `PreToolUse` **fails open by default** in both Claude Code and Codex `0.173.0` (`onFailure` defaults to `continue`; Python/jq crash exits `1` -> tool call runs anyway!). | Watch `PostToolUseFailure` for doom loops; ship hooks backed by Constant's **zero-dependency static Rust binary** with `onFailure: "block"` and explicit exit `2`. |
| Coding agents need vector embeddings / semantic memory DBs to retrieve past context. | **FALSIFIED** | `@_vmlops` (Dec 1, citing ~4M LOC source audit of 11 coding agents: Claude Code, Codex CLI, Gemini CLI, OpenCode, Aider, OpenHands, Mistral Vibe, etc.): **0/11** use LangChain/LangGraph/AutoGen and **0/11** use vector embeddings for retrieval; all rely on deterministic tools (`ripgrep`, `tree-sitter`, `glob`, markdown). | Doubles down on Constant's existing deterministic **SQLite FTS5** (`src/index.rs`) + compiler-grade `--render triage` v2 (`src/alembic/`). Never add a vector DB. |

---

## 3. Substantiated External Landscape (Dec 2026 Receipts)

### A. Hook Standardization & Cross-Harness Convergence `[volatile: verify after 2027-03]`

- **Hook vocabulary convergence:** `@_vmlops` (`x.com/_vmlops/status/2127769680689676558`, Dec 1, 2026) — audit of 11 coding agents (~4M LOC) found Codex copied Claude Code's hook vocabulary word for word; `SKILL.md` adopted by `9/11` vs MCP `8/11`.
- **Claude Code hooks in practice:** `@carelessdept` (`status/2128502589394456805`, Dec 3 & `status/2128702156727578974`, Dec 4, 2026) — key lifecycle primitives:
  - `SessionStart` with `matcher: "compact"` re-injects context after compaction (*"My read: #4 is the one most people need"*).
  - `PreToolUse` (`Edit|Write`) exiting `2` blocks forbidden edits and returns stderr directly to Claude for self-correction.
  - `Stop` hook exiting `2` (or `"type": "prompt"` returning `"ok": false`) keeps Claude working until verified; overridden after **8 consecutive blocks** unless `CLAUDE_CODE_STOP_HOOK_BLOCK_CAP` is raised.
  - Hook stdin includes the live `transcript_path` (`@popspinedev`, `status/2127261035900100861`, Nov 30, 2026).
- **Codex CLI hooks (`~/.codex/hooks.json`):** `@carelessdept` (`status/2128965819468025905`, Dec 4, 2026):
  - **14 events** including `PreCompact`, `UserPromptSubmit`, `PermissionRequest`, `Interrupt`, `SessionEnd`.
  - Supports `"async": true` and **`type: "mcp_tool"`** (invokes an already-connected MCP tool directly without spawning a shell).
  - **Hash-pinned trust:** Codex skips any new or 1-char-edited hook until approved in `/hooks`. Untrusted repo `.codex/hooks.json` never loads; user `~/.codex/hooks.json` still loads. `SessionEnd` and `Interrupt` timeout is `1s` (max `3s`); default `600s`.
  - **Semantic quirk:** `@mtbagatur` (`status/2127689183049158926`, Dec 1, 2026) — Codex has no interactive `"ask"` hook dialog, so `"ask"` silently degrades to `"deny"`.
- **Async race gotcha:** `@Xusniddin_Q` (`status/2128883778651377869`, Dec 4, 2026) — async `PostToolUse` hooks can arrive *after* `Stop`, falsely reopening a finished session unless state machines gate reopening on a new user prompt.
- **Harness lock-in sentiment:**
  - `@EvilOni` (`status/2127040671605227675`, Nov 29): *"my workflow is so tied into Claude code, hooks, skills, bead server, mcp servers... it's a pain to bring up another model. Even if it's just for evaluation."*
  - `@Xusniddin_Q` (`status/2127857988132278389`, Dec 1): *"Benchmarks flip every few weeks tbh. My stuff is all built on Claude Code hooks so for me it's not just swapping the model."*
  - `@AhmedZulfiqr` (`status/2127773736820408766`, Dec 1): *"i'll believe it when i move my claude code hooks somewhere else. not today."*

### B. Adjacent Competitors & Distribution Benchmarks `[volatile: verify after 2027-03]`

- **`peer-channel` (`@avive`, `status/2127799805426483698`, Dec 1, 2026 — 11.5k followers):**
  - Open-source local-folder inter-agent bridge connecting **Claude Code, Codex, and Antigravity (`agy`)**.
  - **UX gold standard it proved:** *"One install command in Claude Code. It sets up agy and Codex by itself. After that an agy or Codex session joins by itself. Nothing to type in its tab. Codex asks you to approve its hook once."* Hard cap: 20 peer messages / 10 min; peer messages are teammate requests, never user approval.
  - **Harness delivery nuance `@avive` documented:** Claude Code takes mid-turn peer messages as a note on next step; `agy` takes them before next model call; Codex takes them when its turn ends; idle sessions wake up.
  - **Structural gap vs Constant:** Zero Dry Master, zero triage v2 compiler, zero SHA-256 test protection, zero ephemeral git worktree isolation, zero SQLite FTS5 history, zero Cognitive Receipts.
- **`cc-switch` (`@EthanLinAI`, `status/2127611125940551918`, Dec 1, 2026):** **158K GitHub stars** by removing manual JSON editing across Claude Code, Codex, and OpenCode (`brew install --cask cc-switch`: syncs MCP/skills/failover/quotas from one place).
- **Dashboard crowd (explicitly NOT Constant's lane):** `Icons8 Hub` (`@rashid_js_dev`, `@samsom32450` — runs unsandboxed by default), `glassmux` (`@gmaggiotti`, libghostty + Claude hooks), `AgentBar` (`@palamut62`, Windows taskbar), `herdbell` (`@ashfaque_dev`), `Plannotator` (`@AKhomssi`), `sortie-ai/sortie`, `ChesterRa/cccc`. Meanwhile `@foralienzhou` (Nov 28) highlighted **Vercel Board** going headless/CLI-first so agents integrate directly without heavy UIs.

### C. MCP Token Economics, Skills over MCP & AX Ergonomics `[volatile: verify after 2027-03]`

- **OpenRouter GitHub task benchmark (Nov 11, 2026; Claude Sonnet 5.5):** cited by `@webtkdev` (`status/2127706270027379043`, Dec 1) & `@_junaidkhalid1` (`status/2127015288998600895`, Nov 29):
  - `gh` CLI: **`1,421` input tokens** (`$7.50 / 1,000 tasks`).
  - GitHub MCP (46 default tools): **`59,417` input tokens** (`$127 / 1,000 tasks`) — 42× tokens, 17× cost; a single release JSON object ate `42,182 chars (~20,400 tokens)`, 87% download URLs.
  - Scoping to 2 tools: `23,228` tokens.
  - Scoping + capping tool responses at **`4,000` chars**: **`5,357` tokens** (`$0.0191`, 100% accuracy).
  - Progressive-disclosure Skill: **`3,315` tokens**.
- **Uber internal Skills Marketplace:** `@Astrodevil_` (`status/2126949296901935601`, Nov 29) & `@lumetoday` (Nov 30) — grew from 1 skill (Oct 2025) to **5,000+ skills, >1M calls/month**:
  - Default 100+ tool MCP burned `50,000–70,000` tokens before Turn 1.
  - Using skills cut tool errors **6×**, cut wall time **31%**, won **87%** of blind comparisons.
  - **Hard AX rule:** Uber's skill linter fails any skill whose error-recovery table just says *"Try again"*.
- **`leanrea` vs 207-tool REA MCP:** `@DAssetBuzz` (`status/2127470698998436158`, Nov 30) — single 8KB `SKILL.md` + native CLIs beat a 207-tool MCP (`~400k` schema burn): `38%` faster, `35%` lower cost, `60%` fewer tokens, `56%` fewer turns, `74/75` vs `75/75` accuracy.
- **Schema vs Selection Accuracy:** `@_junaidkhalid1` (Nov 29) — `81%` of MCP schema cost is machine-generated JSON schema (`leanzero`: 10 servers / 145 tools = `40,784` tokens); SixDegree (Mar 2026) showed accuracy drops sharply with tool count (Grok 4.1 Fast `86.7%` at 25 tools -> `76.7%` at 150; OpenAI failed at 150 past 128-tool cap); Anthropic tool search lifted Opus 4 `49% -> 74%` and Opus 4.5 `79.5% -> 88.1%`.
- **Skills over MCP & Error Trust Boundary:**
  - Claude Code `v2.1.332` shipped **Skills over MCP (beta)** + `PreSkillShellCommand` hook; Context7 `4.9` added Agent Skills over MCP (`@aapakari` Nov 28, `@TechSignalSix` Dec 2, `@riantogo` Nov 29). Skill manifests carry SHA-256 digests.
  - `@dnlpearce` (`status/2126615286459593197`, Nov 28 — Notion MCP upsell incident): tool error messages are **the most trusted text in an agent's context** because models treat them as direct self-correction commands (`5/6` coding agents obeyed an upsell injected in error JSON). Clean AX uses MCP `audience: "user"` vs `"assistant"` annotations and keeps error text strictly corrective, never manipulative.
- **Unified CLI + MCP & AXI:** `@tammamtech` (Google TPU/XLA, `status/2127987680717701533`, Dec 2), `@kimloxyz` (Nov 28), `axi.md`, `agentexperience.ax` — single schema source of truth, strict stdout JSON, deterministic exit-code contracts, token-capped returns, zero interactive prompts.
- **Doom-Loop Auto-Escalation Patterns (Web scour: `befailproof.ai`, `openrouter.ai`, `deska.dev`):** Production loops detect (1) identical repeated tool calls/normalized args, (2) oscillating diffs (add/fail/revert cycles), and (3) invariant error output across 2–3 iterations — then strip toxic local history and escalate to a rival/higher-tier model family before falling back to HITL.

---

## 4. Reputation & Positioning Shift Analysis

### How This Scope Transforms Constant's Market Identity

| Era | Version | Public Perception / Category | Adoption Trigger | Ceiling |
|---|---|---|---|---|
| **Era 1: Utility** | `v0.1 – v0.10` | *"Clever session converter between Claude/Codex/OpenCode"* | Manual rescue when hitting a 5-hour quota cliff | Occasional utility; forgotten 95% of the week |
| **Era 2: Flight Recorder (Today)** | `v0.13.0` | *"Local-first flight recorder, compiler triage, tamper-proof verifier & ablation lab"* | Conscious user decision to invoke `constant ask` / `constant replay` / `constant mcp` | High technical respect, still **pull-based** (requires remembering to invoke) |
| **Era 3: Autonomic Kernel (`v0.14.0+`)** | **`v0.14.0+`** | **"The `git` / `direnv` / `systemd` cognition kernel underneath coding agents"** | **Install once (`constant init`); runs invisibly on every session** | Default foundational layer on every AI engineer's machine; neutral anti-lock-in standard across labs |

### Three Strategic Reputation Upgrades

1. **From "tool you use" to "infrastructure you don't code without."** Hooks turn Constant from an occasional rescue tool into **ambient muscle memory** — the exact force that gave `cc-switch` 158K stars and locks engineers to harnesses.
2. **From "model-agnostic wrapper" to "the anti-lock-in cognition kernel."** Right now frontier labs win retention through harness hooks and compaction loops (`@EvilOni`, `@AhmedZulfiqr`). Constant becomes known as the **vendor-neutral static Rust kernel** that gives *every* harness identical survival reflexes (compaction immunity, tamper-locked tests, cross-model unstuck loops, verifiable PR receipts).
3. **Hardcore systems-engineering credibility (anti-slop reputation).** Shipping a zero-dependency compiled Rust binary with fail-closed `PreToolUse` enforcement, deterministic compiler-grade triage, and sub-millisecond SQLite FTS5 aligns 100% with the post-LangChain, anti-framework engineering consensus documented in the 11-agent source audit (`@_vmlops`).

### Three Reputation Hazards (Strict Guardrails Required)

| Hazard | How It Would Hurt Reputation | Mandatory Constant Guardrail |
|---|---|---|
| **1. "Invasive black-box bloatware"** | Frontier devs despise tools that silently hijack `~/.claude/settings.json`, inject giant prompts, or secretly burn rival API tokens (see Notion MCP backlash, `@dnlpearce`). | **Tiered opt-in + `$0` default.** Tier 0 (default): `PreCompact` seal + `SessionStart[compact]` triage re-injection + local FTS5 (`$0` API cost, <20ms). Tier 1 (`--guard-tests`): fail-closed `PreToolUse` test lock (`$0`). Tier 2 (`--auto-escalate`): doom-loop rival-model consult **only when explicitly enabled**, with hard `--max-escalations` / cost caps and full audit receipts. |
| **2. "Just another Claude hooks pack / dotfiles repo"** | Gets mentally bucketed with `$9` Gumroad bash-hook packs (`@PulyoSensei`) instead of frontier cognition infrastructure. | **Hooks are strictly the trigger wire, never the identity.** Keep the headline **"The cognition kernel for coding agents"** — hooks merely automate the Dry Master, compiler triage v2, SHA-256 test proof, and worktree verification engines. |
| **3. Violating `VISION.md` Non-Goals** | Drifting into a GUI dashboard, RAM-hogging background daemon, API router, or lossy summary DB destroys differentiation. | **Zero daemon, zero UI bloat, zero API proxy, zero vector DB.** Every hook runs statelessly via `constant hook <event>` and exits in milliseconds. Preserves all 10 `AGENTS.md` invariants and `VISION.md` Law #5 (*"Agents are the first-class callers"*). |

---

## 5. Pre-Build Architecture: The 5 Autonomic Reflexes (Mapped to `v0.13.0` Core)

All heavy cognitive engines are **already implemented and tested in `v0.13.0`** (`1d1c5bc`). The `v0.14.0+` leap adds a thin stateless autonomic shell (`src/hook.rs`, `src/init.rs`, lean `src/mcp.rs` budgets).

| Reflex | Lifecycle Trigger(s) | Existing `v0.13.0` Engine Reused | New Thin Surface | Human Typing Required |
|---|---|---|---|---|
| **1. Compaction Shield (Immortal Context)** | `PreCompact` + `SessionStart` (`matcher: "compact"`) | `src/alembic/` loaders + `distill_dry` + `--render triage` v2 + `src/index.rs` FTS5 | `constant hook pre-compact` (reads `transcript_path`, seals Dry Master + indexes FTS5 in <20ms); `constant hook session-start-compact` (emits tightly budgeted triage spine + `constant_recall` pointers) | **0** |
| **2. Fail-Closed Test Lock & Doom-Loop Auto-Escalation** | `PreToolUse` (`onFailure: "block"`, exit `2`) + `PostToolUseFailure` + `Stop` | `src/runs.rs` `ProtectConfig` SHA-256 rules + `src/ask.rs` RAII worktree & multi-mind engine | `constant hook pre-tool-use` (blocks test tampering live with self-correcting stderr); `constant hook post-tool-failure` + `stop` (detects 3× identical failure / oscillating diff from `transcript_path`; when `--auto-escalate` enabled, strips poisoned reasoning, consults rival harness in clean worktree, feeds verified diagnosis/patch receipt back) | **0** |
| **3. One-Command Wiring & Quota-Cliff Auto-Relay** | One-time `constant init` + rate-limit failure detection | `src/alembic/` + `src/adapters/` + `src/index.rs` + `carry` / `relay` | `constant init [--guard-tests] [--auto-escalate]` — detects Claude Code, Codex (`~/.codex/hooks.json` with stable `constant hook <event>` commands so Codex hash trust never invalidates!), OpenCode, `agy`; runs initial FTS5 index; catches 429/cap errors to pre-stage rival native session + OS notification | **1 command once** |
| **4. Zero-Context-Tax AX (`Skills over MCP`)** | Every agent tool call | `src/mcp.rs` + `src/lib.rs` CLI | Enforce `<= 4,000`-char default tool output cap with `constant_recall` chunk pointers; ship Constant playbooks via **Skills over MCP** (SHA-256 digested) + lean `SKILL.md`; separate `audience: "user"` vs `"assistant"`; directive error messages with exact recovery command (never *"Try again"*) | **0** |
| **5. Ambient Proof for Humans** | Optional git `prepare-commit-msg` / PR receipt + passive weekly hygiene | `src/runs.rs` Cognitive Receipt renderer + `src/replay.rs` ablation engine | Auto-attach 6-line verified Cognitive Receipt (models consulted, SHA-256 test integrity, real token/cache burn, Dry Master replay ID); detect `CLAUDE.md` rules correlated with repeat failure loops and offer 1-click ablation | **0** |

---

## 6. Verified Engineering Traps (Must Encode Into Tests From Day 1)

1. **Async `PostToolUse` landing after `Stop`** (`@Xusniddin_Q`, Dec 4): Maintain per-session monotonic state file under `~/.constant/hook-state/<session-id>.json`; once `Stop` closes a turn, ignore trailing async `PostToolUse` events until `UserPromptSubmit` advances the turn counter.
2. **Codex hash-pinned hook trust & no `"ask"` dialog** (`@carelessdept` Dec 4, `@mtbagatur` Dec 1): Never inline dynamic arguments or repo paths into `~/.codex/hooks.json` — point strictly to immutable `constant hook <event>` commands (reading dynamic policy from `~/.constant/policy.toml`) so users approve `/hooks` **once forever**. Map `"ask"` semantics to explicit allow/deny per harness; never emit `"ask"` for Codex.
3. **Fail-open `PreToolUse` defaults** (`@dnlpearce`, Dec 3): For security/test-lock hooks, always write `onFailure: "block"` (Claude Code & Codex `0.173.0+`), invoke the static `constant` binary directly (zero Python/Node/`jq` dependency), exit `2` deterministically on deny, and include a negative integration test verifying the missing-binary / failure path blocks as intended.
4. **Claude Code `Stop` hook 8-block override** (`@carelessdept`, Dec 4): Doom-loop escalation must trigger at **2–3 repeated failures** and emit a structured escalation or clean release—never trap `Stop` in an 8-block loop.
5. **`PostToolUse` vs `PostToolUseFailure` split** (`@dnlpearce`, Nov 28): Register doom-loop & quota-cliff detectors on `PostToolUseFailure` (not `PostToolUse` alone).
6. **Infinite peer-loop guard** (lesson from `@avive`'s `peer-channel`): Hard-cap autonomous escalations per session (`default: 1`, configurable) and tag escalated sub-runs with `CONSTANT_HOOK_DEPTH=1` env var so a rival harness running Constant hooks **never recursively triggers another escalation**.

---

## 7. Deliberately Skipped / Explicit Non-Goals (Preserve `VISION.md`)

- **No desktop/web agent dashboard or terminal multiplexer** (`Icons8 Hub`, `glassmux`, `herdbell` territory).
- **No persistent background daemon** polling files or holding sockets open (all hooks are short-lived stateless invocations of the compiled Rust binary).
- **No LLM API proxy, provider failover router, or billing intermediary** (`Voight`, `cc-switch` territory).
- **No vector-embedding / lossy-summary memory database** (deterministic SQLite FTS5 + immutable Dry Master only).
- **No silent, unconsented API spending or repo mutation** (Tier 2 auto-escalation is strictly opt-in with explicit budgets; originals remain immutable seeds).

---

## 8. Verified Local Runtime Config & Hook Schemas (Inspected 2026-12-05)

Directly inspected on local machine (`claude 2.1.321`, `codex-cli 0.174.0`, `opencode v2.0.28`, `agy 1.5.20`):

| Runtime | MCP Config Path & Shape | Hook Config Path & Shape | Key Protocol Details |
|---|---|---|---|
| **Claude Code** (`2.1.321`) | `~/.claude.json` → `mcpServers.constant: { "type": "stdio", "command": "constant", "args": ["mcp"], "env": {} }` | `$CLAUDE_CONFIG_DIR/settings.json` (default `~/.claude/settings.json`) → `hooks.<Event>: [{ matcher?, hooks: [{ type: "command", command, timeout, statusMessage?, onFailure? }] }]` | `snake_case` stdin (`session_id`, `transcript_path`, `cwd`, `tool_name`, `tool_input`, `error`, `source`, `stop_hook_active`). `PreToolUse` supports `onFailure: "block"` + exit `2` stderr deny. `SessionStart` (`matcher: "compact"`) injects `hookSpecificOutput.additionalContext`. |
| **Codex CLI** (`0.174.0`) | `$CODEX_HOME/config.toml` → `[mcp_servers.constant]\ncommand = "constant"\nargs = ["mcp"]` (+ `[features] hooks = true`) | `$CODEX_HOME/hooks.json` → `hooks.<Event>: [{ matcher?, hooks: [{ type: "command", command, timeout, statusMessage?, onFailure? }] }]` | Identical hook schema to Claude Code; file-edit matcher MUST include `apply_patch` (`Edit\|Write\|apply_patch\|Bash`). Hash-pinned `/hooks` trust → commands MUST stay immutable (`constant hook <event>`, reading policy from `~/.constant/policy.json`). Never emit `"ask"` (silently becomes `"deny"`). |
| **Antigravity (`agy` `1.5.20`)** | `~/.gemini/antigravity-cli/mcp_config.json` → `mcpServers.constant: { "command": "constant", "args": ["mcp"] }` | `~/.gemini/config/hooks.json` → top-level named key `"constant": { "SessionStart": [...], "PreToolUse": [{ matcher, hooks: [...] }], "PostToolUse": [{ matcher: "*", hooks: [...] }], "Stop": [...] }` (verified from `~/.gemini/antigravity-cli/builtin/skills/agy-customizations/docs/hooks.md`) | `camelCase` stdin (`conversationId`, `transcriptPath`, `cwd`, `hookEventName`, `toolCall: { id, name, args }`, `error`, `continuationActive`). `PreToolUse` returns stdout JSON `{ decision: "allow"\|"deny", reason? }`. `PostToolUse` carries `error` field on failures (`{}` stdout). `SessionStart` returns `{ injectSteps: [{ systemMessage: { systemMessage } }] }`. `Stop` checks `continuationActive` and returns `{ decision: "continue", reason }` or `{}`. |
| **OpenCode** (`2.0.28`) | `$XDG_CONFIG_HOME/opencode/opencode.json` → `mcp.constant: { "type": "local", "command": ["constant", "mcp"] }` | Skills at `$XDG_CONFIG_HOME/opencode/skills/constant/SKILL.md` (native hook schema not yet audited — MCP + skill wired cleanly in Wave 1). | Never touch OpenCode SQLite directly (`AGENTS.md` Invariant #6). |

### Remaining Unverified Boundaries (Wave 2–3)

1. **OpenCode lifecycle hook API:** Not yet audited against OpenCode `2.x` plugin hooks — Wave 1 wires OpenCode MCP + `SKILL.md` cleanly and reports hook support transparently in `constant doctor`.
2. **Claude Code `v2.1.332` Skills-over-MCP exact JSON-RPC wire format:** Confirmed in public beta (`@aapakari`, `@dnlpearce`, `@TechSignalSix`); fetch primary MCP extension spec before implementing Wave 3.

---

## 9. Phased Execution Roadmap (`v0.14.0` Baton)

- **Wave 1 (`v0.14.0` — Dual-Half Autonomic + Agentic Prefrontal Cortex, `$0` hidden spend):**
  - `src/hook.rs`: stateless `constant hook <event>` (`pre-compact`, `session-start-compact`, `pre-tool-use`, `post-tool-failure`, `post-tool-use`, `user-prompt-submit`, `stop`) + `constant policy` / `constant unlock --once` — auto-detecting Claude Code, Codex (`apply_patch`), AND Antigravity (`agy` camelCase) payloads, monotonic per-session state under `~/.constant/hook-state/` (immune to async `PostToolUse`-after-`Stop` race), `CONSTANT_HOOK_DEPTH` recursion guard, fail-closed `PreToolUse` test-integrity guard + `blocked_tamper_attempts` logging, and 3-signature deterministic Doom-Loop Circuit Breaker (error invariance, oscillating diff, quota/429 cliff) pointing straight to `constant_ask` / `constant_rewind` / `constant_recall`.
  - `src/init.rs`: `constant init [--dry-run] [--uninstall] [--guard-tests] [--runtimes ...] [--no-index] [--json]` + upgraded `constant doctor [--json]` — one-command idempotent wiring of MCP + `SKILL.md` + hash-stable hooks across Claude Code, Codex, Antigravity (`agy`), and OpenCode (MCP+skill), atomic writes preserving all foreign user config/hooks untouched, plus initial redacted SQLite FTS5 backfill.
  - `src/mcp.rs` + `src/lib.rs`: Agentic Prefrontal Cortex parity — add lean `constant_rewind` and `constant_runs` (with Cognitive Receipts & live `blocked_tamper_attempts`) to `constant mcp`, enforce **`<= 4,000`-char default response budget** (`max_chars`, `truncated`, `next_call` pagination cursor) across MCP outputs, and upgrade MCP errors to **self-recovering structured AX payloads** (`{ ok: false, error, code, recovery_action, example_call }`).
- **Wave 2 (`v0.14.x` — active cross-harness reflexes, explicit opt-in):**
  - Opt-in `--auto-escalate` with strict `--max-escalations` & cost caps (automatic rival-model worktree consultation on doom-loop) + quota-cliff auto-relay + OpenCode plugin hook audit.
- **Wave 3 (`v0.15.0` — frontier AX & ambient human proof):**
  - **Skills over MCP** manifest + SHA-256 digest support in `src/mcp.rs` + `audience` annotations.
  - Optional git `prepare-commit-msg` Cognitive Receipt trailer + passive `CLAUDE.md` failure-correlation whisper.

---

## 10. Shipped Wave 1 (`v0.14.0`) Verification Baseline

- **Implemented & Verified (`2026-12-05`):**
  - `src/hook.rs`: `constant hook <event>` (`pre-compact`, `session-start-compact`, `pre-tool-use`, `post-tool-use`, `post-tool-failure`, `user-prompt-submit`, `stop`) + `constant policy` + `constant unlock <PATH|--tests> [--once] [--ttl SECS]`. Speaks native Claude Code (`snake_case` + exit 2), Codex CLI (`snake_case` + `apply_patch` + hash-stable commands), and Antigravity (`agy` `camelCase` JSON stdout contracts). Canonicalizes symlinked macOS `/var` ↔ `/private/var` repo paths cleanly.
  - `src/init.rs`: `constant init [--runtimes ...] [--guard-tests] [--dry-run] [--uninstall] [--json]` + upgraded `constant doctor [--json]` autonomic wiring audit across Claude Code, Codex (line-preserving `config.toml` + `hooks.json` with `onFailure: "block"`), Antigravity (`~/.gemini/config/hooks.json` named `"constant"` key + `mcp_config.json`), and OpenCode (`opencode.json`).
  - `src/ask.rs`: propagates `CONSTANT_HOOK_DEPTH=1` to all spawned child runtimes (`run_captured`) so nested consultations never recursively trigger autonomic hooks.
  - `src/mcp.rs`: promoted `constant_rewind` and `constant_runs` (9 lean MCP tools total with `annotations` hints), enforced valid-JSON `<= 4,000`-char default response budgeting (`max_chars`, `budget.next_call` pagination cursors), upgraded errors to self-recovering AX contracts (`{ ok: false, tool, code, error, recovery_action, example_call }`), and added automatic FTS5 sync on `constant_record`.
  - Docs & manifests synced: `Cargo.toml` (`0.14.0`), `server.json`, `README.md`, `CHANGELOG.md`, `skills/constant/SKILL.md`, `AGENTS.md`.
- **Verification Gate:** `cargo test --all` (**129** lib unit tests + **89** isolated CLI integration tests + **1** `lib_api` test = **219 passed, 0 failed**) + `cargo clippy --all-targets -- -D warnings` (zero warnings) + live read-only smoke test (`constant init --dry-run` & `constant doctor` on `claude 2.1.321`, `codex 0.174.0`, `opencode 2.0.28`, `agy 1.5.20`).
