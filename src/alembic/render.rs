//! The renderer — the "prepared desk" for carried conversations.
//!
//! Doctrine: the CONVERSATION is total and lives in the record; the CONTEXT a
//! runtime wakes up to is a compiled VIEW of it. Today's default view is the
//! whole thread verbatim. The paged view rearranges it for attention physics:
//!
//!   [head card]  orientation + goal + how to recall filed turns
//!   [index]      one line per filed turn, each with a recall address
//!   [tail]       the most recent turns, verbatim
//!
//! Two laws, fixed in stone:
//!   1. The renderer makes ZERO model calls. It indexes; it never summarizes.
//!      A table of contents cannot hallucinate.
//!   2. Nothing is lost — every filed turn is one `constant recall` away in
//!      the record volume this very carry wrote. Indexed is not dropped.
//!
//! Synthetic head/index messages start with `[constant:` — a marker
//! `is_scaffold` recognizes, so the NEXT distillation strips them instead of
//! carrying stale desk furniture forward (self-cleaning, like the runtimes'
//! own injected scaffold).

use super::ir::{ContentBlock, MessageEvent, SessionEvent, UniversalSession};

/// Verbatim-tail budget for the paged / triage views, in characters (a rough
/// token proxy; ~6k tokens). The tail always keeps at least [`MIN_TAIL_TURNS`].
pub const TAIL_BUDGET_CHARS: usize = 24_000;
/// The tail never shrinks below this many turns, budget or not.
pub const MIN_TAIL_TURNS: usize = 4;
/// Passing tool outputs longer than this are collapsed into deterministic
/// recall pointers under [`RenderMode::Triage`] (failing tools stay verbatim).
pub const TRIAGE_PASSING_TOOL_CAP_CHARS: usize = 400;
/// Maximum number of older constraint turns pinned verbatim in triage mode.
const MAX_PINNED_TURNS: usize = 12;
/// Maximum characters per pinned older constraint turn (recall gets the rest).
const PINNED_TURN_CLIP_CHARS: usize = 1_200;
/// Maximum earlier failing tool results rescued into the failure ledger.
const MAX_RESCUED_ERRORS: usize = 12;
/// Character cap per rescued earlier failing tool result.
const RESCUED_ERROR_CLIP_CHARS: usize = 600;

/// How a projection compiles the Dry Master for the arriving runtime.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RenderMode {
    /// Whole conversation verbatim (default).
    #[default]
    Full,
    /// Recency-based paging: older turns filed in an index, recent tail verbatim.
    Paged,
    /// Typed anti-compaction triage: pins root goal & user constraints verbatim,
    /// preserves failing tool outputs, collapses bulky passing tool outputs into
    /// recall pointers, and keeps the recent tail verbatim (zero LLM calls).
    Triage,
    /// Severed Innie projection (A.T. Field isolation): strips 100% of prior
    /// assistant prose, rationalizations, and dead-end narrative; preserves only
    /// Turn 1's root goal, user constraints, unresolved failing tool outputs,
    /// and live git ground truth to break Reasoning Fixation (`MemTrapBench`).
    Severed,
}

impl RenderMode {
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "full" => Ok(Self::Full),
            "paged" => Ok(Self::Paged),
            "triage" => Ok(Self::Triage),
            "severed" | "sever" => Ok(Self::Severed),
            other => anyhow::bail!("unknown render mode: {other} (full|paged|triage|severed)"),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Paged => "paged",
            Self::Triage => "triage",
            Self::Severed => "severed",
        }
    }
}

/// What a paged or triage render did, for the receipt.
#[derive(Debug, Default, Clone, Copy)]
pub struct RenderStats {
    /// Turns kept verbatim in the tail (surfaced by `constant audit`).
    pub verbatim: usize,
    /// Turns filed into the index (recallable from the record, not dropped).
    pub indexed: usize,
    /// Earlier load-bearing constraint turns pinned verbatim under triage mode.
    pub pinned: usize,
    /// Bulky passing tool outputs replaced with recall pointers under triage mode.
    pub triaged_tools: usize,
    /// Earlier duplicate file reads pruned (Kildall dead-store elimination) under triage mode.
    pub superseded_reads: usize,
    /// Earlier tool failures folded after a later passing run of the same action under triage mode.
    pub resolved_errors: usize,
}

/// Non-mutating estimate of total rendered characters (messages + tool I/O)
/// used by `constant audit` and benchmark telemetry.
pub fn rendered_char_size(session: &UniversalSession) -> usize {
    session
        .events
        .iter()
        .map(|ev| match ev {
            SessionEvent::Message(m) => joined_text(m).chars().count(),
            SessionEvent::ToolCall(tc) => {
                tc.name.chars().count() + format_json_body(&tc.arguments).chars().count()
            }
            SessionEvent::ToolResult(tr) => format_json_body(&tr.output).chars().count(),
            SessionEvent::Reasoning(r) => r.summary.iter().map(|s| s.chars().count()).sum(),
        })
        .sum()
}

/// Non-mutating triage v2 preview: `(full_chars, triage_chars, RenderStats)`.
pub fn triage_preview(
    session: &UniversalSession,
    tail_budget_chars: usize,
) -> (usize, usize, RenderStats) {
    let full_chars = rendered_char_size(session);
    let mut clone = session.clone();
    let stats = render_triage_consult(&mut clone, "handle", 1, tail_budget_chars);
    let triage_chars = rendered_char_size(&clone);
    (full_chars, triage_chars, stats)
}

/// One conversational turn: (1-based turn number, role, joined text).
///
/// THE shared numbering between the index a projection shows and what
/// `constant recall` resolves — both sides must call this and nothing else,
/// or addresses drift.
pub fn message_turns(session: &UniversalSession) -> Vec<(usize, String, String)> {
    let mut turns = Vec::new();
    for event in &session.events {
        let SessionEvent::Message(message) = event else {
            continue;
        };
        let text = joined_text(message);
        if text.trim().is_empty() {
            continue;
        }
        turns.push((turns.len() + 1, message.role.clone(), text));
    }
    turns
}

fn joined_text(message: &MessageEvent) -> String {
    message
        .blocks
        .iter()
        .filter_map(|b| b.text.as_deref())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Where the verbatim tail begins (0-based turn index): the newest turns whose
/// combined size fits the budget, never fewer than [`MIN_TAIL_TURNS`]. The one
/// tail-selection function — both [`render_paged`] and [`render_stats`] call it,
/// so the audit's numbers and the real render can never disagree.
fn tail_start_for(turns: &[(usize, String, String)], tail_budget_chars: usize) -> usize {
    let mut tail_start = turns.len();
    let mut used = 0usize;
    for (i, (_, _, text)) in turns.iter().enumerate().rev() {
        let cost = text.chars().count() + 64;
        if used + cost > tail_budget_chars && turns.len() - i > MIN_TAIL_TURNS {
            break;
        }
        used += cost;
        tail_start = i;
    }
    tail_start
}

/// What a paged render WOULD do to this session, computed WITHOUT mutating it:
/// how many newest turns stay verbatim vs how many older turns get filed into
/// the index. The read-only half of the renderer — `constant audit` uses it to
/// show, per hop, what the pager keeps on the desk vs files in the cabinet.
pub fn render_stats(session: &UniversalSession, tail_budget_chars: usize) -> RenderStats {
    let turns = message_turns(session);
    if turns.is_empty() {
        return RenderStats::default();
    }
    let tail_start = tail_start_for(&turns, tail_budget_chars);
    RenderStats {
        verbatim: turns.len() - tail_start,
        indexed: tail_start,
        pinned: 0,
        triaged_tools: 0,
        superseded_reads: 0,
        resolved_errors: 0,
    }
}

/// First line of a turn, clipped for the index (also the trail explorer's
/// turn-index rows — one previewer, so the two views never drift).
pub(crate) fn preview(text: &str, max: usize) -> String {
    let line = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let mut out: String = line.chars().take(max).collect();
    if line.chars().count() > max {
        out.push('\u{2026}');
    }
    out
}

/// Best-effort git head metadata `(branch, short_commit)` for stamping a dry
/// master snapshot. Deterministic reads only; `(None, None)` outside a repo.
pub fn git_head(cwd: Option<&std::path::Path>) -> (Option<String>, Option<String>) {
    let Some(dir) = cwd else {
        return (None, None);
    };
    let run = |args: &[&str]| -> Option<String> {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let branch = run(&["branch", "--show-current"]).or_else(|| {
        run(&["rev-parse", "--is-inside-work-tree"]).map(|_| "detached".to_string())
    });
    let commit = run(&["rev-parse", "--short=12", "HEAD"]);
    (branch, commit)
}

/// Best-effort one-line git anchor for the head card (branch · changes ·
/// last commit). Deterministic reads only; None when not a repo.
pub fn git_anchor(cwd: Option<&std::path::Path>) -> Option<String> {
    let dir = cwd?;
    let run = |args: &[&str]| -> Option<String> {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let branch = run(&["branch", "--show-current"])?;
    let dirty = run(&["status", "--porcelain"])
        .map(|s| s.lines().count())
        .unwrap_or(0);
    let last = run(&["log", "-1", "--format=%h %s"]).unwrap_or_default();
    Some(format!(
        "branch {} \u{b7} {} modified \u{b7} last commit: {}",
        if branch.is_empty() { "detached" } else { &branch },
        dirty,
        preview(&last, 60),
    ))
}

/// Capture a redacted snapshot of the live git working tree (`branch`, `HEAD`,
/// `git status --short`, and `git diff --stat`) for `constant relay`, so the
/// arriving rival harness trusts disk reality over any stale transcript claims.
pub fn git_live_ground_truth(cwd: Option<&std::path::Path>) -> Option<String> {
    let dir = cwd?;
    let run = |args: &[&str]| -> Option<String> {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let branch_raw = run(&["branch", "--show-current"])?;
    let branch = if branch_raw.trim().is_empty() {
        "detached"
    } else {
        branch_raw.trim()
    };
    let head = run(&["rev-parse", "--short=12", "HEAD"])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unborn".to_string());
    let status_raw = run(&["status", "--short"]).unwrap_or_default();
    let status_lines: Vec<&str> = status_raw.lines().filter(|l| !l.trim().is_empty()).collect();
    let diff_stat = run(&["diff", "--stat"]).unwrap_or_default();

    let mut block = format!(
        "[constant: live working tree \u{2014} trust disk state over earlier transcript claims]\n\
         repo: branch {branch} @ {head} ({} changed path(s))\n",
        status_lines.len()
    );
    if status_lines.is_empty() {
        block.push_str("status: clean working tree\n");
    } else {
        block.push_str("status:\n");
        for line in status_lines.iter().take(40) {
            block.push_str("  ");
            block.push_str(line);
            block.push('\n');
        }
        if status_lines.len() > 40 {
            block.push_str(&format!("  ... (+{} more paths)\n", status_lines.len() - 40));
        }
    }
    let trimmed_stat = diff_stat.trim();
    if !trimmed_stat.is_empty() {
        block.push_str("diff --stat:\n");
        block.push_str(&clip_block(trimmed_stat, 1_500));
        block.push('\n');
    }
    let (redacted, _) = super::redact_text(&block);
    Some(redacted)
}

/// Append a `[constant: live working tree]` ground-truth card to a projected
/// session (automatically stripped by `is_scaffold` on future distillations).
pub fn append_live_ground_truth(session: &mut UniversalSession, ground_truth: &str) {
    if !ground_truth.trim().is_empty() {
        session.events.push(synthetic_user(ground_truth.trim()));
    }
}

/// Compile the paged view: replace the session's events with
/// head card + index + verbatim tail. Returns what was kept vs filed.
///
/// The record volume for this hop must already hold the FULL thread — the
/// caller is responsible for writing the record BEFORE rendering (the index
/// addresses point into that volume).
#[allow(clippy::too_many_arguments)]
pub fn render_paged(
    session: &mut UniversalSession,
    handle: &str,
    name: &str,
    chapter: u32,
    from_label: &str,
    to_label: &str,
    anchor: Option<&str>,
    tail_budget_chars: usize,
) -> RenderStats {
    let turns = message_turns(session);
    if turns.is_empty() {
        return RenderStats::default();
    }

    // Choose the verbatim tail (shared math with `render_stats`, so the audit's
    // numbers and the real render can never drift apart).
    let tail_start = tail_start_for(&turns, tail_budget_chars);
    let stats = RenderStats {
        verbatim: turns.len() - tail_start,
        indexed: tail_start,
        pinned: 0,
        triaged_tools: 0,
        superseded_reads: 0,
        resolved_errors: 0,
    };

    let index_note = if stats.indexed > 0 {
        format!(
            "{} earlier turns are FILED in Constant's record (see the index at \
             the very top of this conversation) \u{2014} they are NOT lost. Read \
             any filed turn back exactly as it was said:\n\
             \u{a0}\u{a0}\u{a0} constant recall {handle} ch{chapter:02} <turn or range, e.g. 12 or 12-18>\n",
            stats.indexed
        )
    } else {
        "The whole conversation above is verbatim.\n".to_string()
    };
    let arrival = arrival_card(name, handle, chapter, from_label, to_label, anchor, &index_note);

    // The tail: every original event from the first kept turn onward (tool
    // events riding between kept turns stay interleaved, untouched).
    let cut_event_ix = nth_turn_event_index(session, tail_start);
    let tail = session.events.split_off(cut_event_ix);

    // Layout: [index] + [verbatim tail] + [arrival card]. The card rides the
    // BOTTOM — claude's UI anchors a resumed session there, and the recency
    // edge is where model attention is sharpest (recitation).
    let mut events: Vec<SessionEvent> = Vec::with_capacity(tail.len() + 2);
    if stats.indexed > 0 {
        let mut toc = String::from(
            "[constant: index of filed turns \u{2014} retrieve verbatim with `constant recall`]\n",
        );
        for (n, role, text) in &turns[..tail_start] {
            toc.push_str(&format!(
                "ch{chapter:02}\u{b7}{n}  {role}\u{2192} {}\n",
                preview(text, 88)
            ));
        }
        events.push(synthetic_user(&toc));
    }
    events.extend(tail);
    events.push(synthetic_user(&arrival));
    session.events = events;
    stats
}

/// Deterministic, zero-LLM classifier for load-bearing user constraint turns
/// (inspired by *The Compaction Cliff*, arXiv:2608.22752). Always pins Turn 1
/// (root goal) and any earlier user turn carrying explicit constraint / rule /
/// invariant language so rules never vanish behind a recency fold.
pub fn is_constraint_turn(turn_num: usize, role: &str, text: &str) -> bool {
    if role != "user" {
        return false;
    }
    if turn_num == 1 {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    const CUES: &[&str] = &[
        "must ",
        "must not",
        "never ",
        "do not ",
        "don't ",
        "dont ",
        "invariant",
        "requirement",
        "constraint",
        "always ",
        "avoid ",
        "make sure",
        "important:",
        "rule:",
        "only use",
        "only touch",
        "do not touch",
        "strictly ",
        "forbidden",
        "required",
        // User corrections / reversals that supersede an earlier constraint.
        "instead",
        "switch to ",
        "switched to ",
        "switching to ",
        "let's switch",
        "lets switch",
        "change to ",
        "changed to ",
        "change that to ",
        "now use ",
        "actually ",
        "actually,",
        "scratch that",
        "forget ",
        "no longer ",
        "stop using ",
        "rather than ",
        "from now on",
        "going forward",
        "not anymore",
        "override",
        "supersede",
        "correction:",
        "update:",
    ];
    CUES.iter().any(|cue| lower.contains(cue))
}

fn clip_block(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let cut: String = text.chars().take(max.saturating_sub(1)).collect();
    format!("{cut}\u{2026}")
}

/// Extract a normalized file-read target `(path, optional (start, end) range)`
/// from a `ToolCallEvent` for Kildall dead-store elimination.
fn extract_read_target(tc: &super::ir::ToolCallEvent) -> Option<(String, Option<(u64, u64)>)> {
    let lower = tc.name.trim().to_ascii_lowercase();
    let is_direct_read = matches!(
        lower.as_str(),
        "read"
            | "read_file"
            | "view_file"
            | "open_file"
            | "get_file_content"
            | "cat"
            | "file_read"
            | "readfile"
    );
    if is_direct_read {
        let obj = tc.arguments.as_object()?;
        let path = ["file_path", "path", "Path", "AbsolutePath", "filePath", "target_file", "file"]
            .iter()
            .find_map(|k| obj.get(*k).and_then(serde_json::Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        let norm_path = path.trim_start_matches("./").to_string();
        let start = ["StartLine", "start_line", "offset", "line_start"]
            .iter()
            .find_map(|k| obj.get(*k).and_then(serde_json::Value::as_u64));
        let end = ["EndLine", "end_line", "limit", "line_end"]
            .iter()
            .find_map(|k| obj.get(*k).and_then(serde_json::Value::as_u64));
        let range = match (start, end) {
            (Some(s), Some(e)) => Some((s, e)),
            (Some(s), None) => Some((s, u64::MAX)),
            (None, Some(e)) => Some((0, e)),
            (None, None) => None,
        };
        return Some((norm_path, range));
    }

    // Simple shell `cat <single-path>` read without pipes or redirections.
    if matches!(lower.as_str(), "bash" | "exec_command" | "run_command" | "shell")
        && let Some(cmd) = extract_shell_command(&tc.arguments)
        && !cmd.contains('|')
        && !cmd.contains('>')
        && !cmd.contains("&&")
        && !cmd.contains(';')
    {
        let parts: Vec<&str> = cmd.split_whitespace().collect();
        if parts.len() == 2 && parts[0] == "cat" {
            return Some((parts[1].trim_start_matches("./").to_string(), None));
        }
    }
    None
}

fn extract_shell_command(args: &serde_json::Value) -> Option<String> {
    if let Some(s) = args.as_str() {
        let t = s.trim();
        return (!t.is_empty()).then(|| t.split_whitespace().collect::<Vec<_>>().join(" "));
    }
    let obj = args.as_object()?;
    ["command", "cmd", "CommandLine", "script"]
        .iter()
        .find_map(|k| obj.get(*k).and_then(serde_json::Value::as_str))
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|s| !s.is_empty())
}

/// Extract a canonical action signature `(kind:target)` used to detect when an
/// earlier failing tool invocation is later resolved by a passing run of the
/// exact same command or file edit.
fn extract_action_signature(tc: &super::ir::ToolCallEvent) -> Option<String> {
    let lower = tc.name.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "bash" | "exec_command" | "run_command" | "shell" | "terminal"
    ) {
        return extract_shell_command(&tc.arguments).map(|cmd| format!("shell:{cmd}"));
    }
    if let Some(obj) = tc.arguments.as_object()
        && let Some(path) = [
            "file_path",
            "path",
            "Path",
            "AbsolutePath",
            "filePath",
            "target_file",
            "file",
        ]
        .iter()
        .find_map(|k| obj.get(*k).and_then(serde_json::Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(format!("{lower}:{}", path.trim_start_matches("./")));
    }
    None
}

/// Core typed triage v2 transform shared by `carry --render triage` (with
/// arrival card) and headless `ask`/`replay --render triage` (without arrival
/// prose).
///
/// Zero LLM calls. Applies four deterministic compiler/systems passes over the
/// Dry Master:
/// 1. Pin root goal (Turn 1) + earlier explicit user constraint turns verbatim.
/// 2. Kildall dead-store elimination: collapse earlier duplicate file-read tool
///    results superseded by a later passing read of the same file/range.
/// 3. Resolved-error folding: fold obsolete earlier tool failures once a later
///    passing run of the exact same command/action succeeded, keeping LIVE
///    unresolved failures 100% verbatim.
/// 4. Collapse remaining bulky passing tool outputs behind exact `constant recall`
///    pointers while keeping the recent tail verbatim.
#[allow(clippy::too_many_arguments)]
fn apply_triage(
    session: &mut UniversalSession,
    handle: &str,
    chapter: u32,
    tail_budget_chars: usize,
    arrival: Option<(&str, &str, &str, Option<&str>)>,
) -> RenderStats {
    use std::collections::HashMap;

    let turns = message_turns(session);
    if turns.is_empty() {
        return RenderStats::default();
    }

    let tail_start = tail_start_for(&turns, tail_budget_chars);
    let cut_event_ix = nth_turn_event_index(session, tail_start);

    // Pre-pass across the ENTIRE event stream to build deterministic liveness
    // tables:
    //   - `call_names`: call_id -> tool name
    //   - `call_reads`: call_id -> (normalized_path, optional range)
    //   - `call_sigs`:  call_id -> canonical action signature
    //   - `latest_full_read`:  path -> (event_ix, turn_num) of latest passing full read
    //   - `latest_slice_read`: (path, range) -> (event_ix, turn_num) of latest passing read
    //   - `latest_passing_sig`: action_sig -> (event_ix, turn_num) of latest passing result
    type ReadKey = (String, Option<(u64, u64)>);
    let mut call_names: HashMap<String, String> = HashMap::new();
    let mut call_reads: HashMap<String, ReadKey> = HashMap::new();
    let mut call_sigs: HashMap<String, String> = HashMap::new();
    let mut latest_full_read: HashMap<String, (usize, usize)> = HashMap::new();
    let mut latest_slice_read: HashMap<ReadKey, (usize, usize)> = HashMap::new();
    let mut latest_passing_sig: HashMap<String, (usize, usize)> = HashMap::new();

    {
        let mut scan_turn = 0usize;
        for (ev_ix, event) in session.events.iter().enumerate() {
            match event {
                SessionEvent::Message(m) if !joined_text(m).trim().is_empty() => {
                    scan_turn += 1;
                }
                SessionEvent::ToolCall(tc) => {
                    call_names.insert(tc.call_id.clone(), tc.name.clone());
                    if let Some(rt) = extract_read_target(tc) {
                        call_reads.insert(tc.call_id.clone(), rt);
                    }
                    if let Some(sig) = extract_action_signature(tc) {
                        call_sigs.insert(tc.call_id.clone(), sig);
                    }
                }
                SessionEvent::ToolResult(tr) if !tr.is_error => {
                    let t = scan_turn.max(1);
                    if let Some((path, range)) = call_reads.get(&tr.call_id) {
                        if range.is_none() {
                            latest_full_read.insert(path.clone(), (ev_ix, t));
                        }
                        latest_slice_read.insert((path.clone(), *range), (ev_ix, t));
                    }
                    if let Some(sig) = call_sigs.get(&tr.call_id) {
                        latest_passing_sig.insert(sig.clone(), (ev_ix, t));
                    }
                }
                _ => {}
            }
        }
    }

    // Scan pre-tail region: rescue LIVE UNRESOLVED tool failures while folding
    // obsolete failures that a later passing run already fixed.
    let mut earlier_errors: Vec<(usize, String, String)> = Vec::new();
    let mut turn_num = 0usize;
    let mut resolved_errors = 0usize;

    for (ev_ix, event) in session.events[..cut_event_ix].iter().enumerate() {
        match event {
            SessionEvent::Message(m) if !joined_text(m).trim().is_empty() => {
                turn_num += 1;
            }
            SessionEvent::ToolResult(tr) if tr.is_error => {
                let is_resolved = call_sigs
                    .get(&tr.call_id)
                    .and_then(|sig| latest_passing_sig.get(sig))
                    .is_some_and(|&(pass_ix, _)| pass_ix > ev_ix);
                if is_resolved {
                    resolved_errors += 1;
                    continue;
                }
                if earlier_errors.len() < MAX_RESCUED_ERRORS {
                    let name = call_names
                        .get(&tr.call_id)
                        .cloned()
                        .unwrap_or_else(|| "tool".to_string());
                    let body = format_json_body(&tr.output);
                    earlier_errors.push((
                        turn_num.max(1),
                        name,
                        clip_block(body.trim(), RESCUED_ERROR_CLIP_CHARS),
                    ));
                }
            }
            _ => {}
        }
    }

    // Keep the tail verbatim except:
    //   1. Superseded earlier file reads (Kildall dead-store elimination),
    //   2. Bulky already-resolved tool errors,
    //   3. Bulky passing tool outputs.
    // LIVE unresolved failures ALWAYS stay 100% verbatim.
    let mut tail = session.events.split_off(cut_event_ix);
    let mut tail_turn = tail_start;
    let mut triaged_tools = 0usize;
    let mut superseded_reads = 0usize;

    // Keep track of paths whose earlier reads were dead-store pruned so Pass 4
    // keeps their newest read live (matching the arrival card promise, F-024d).
    let mut pruned_read_paths: std::collections::HashSet<String> = std::collections::HashSet::new();

    for (rel_ix, event) in tail.iter_mut().enumerate() {
        let ev_ix = cut_event_ix + rel_ix;
        match event {
            SessionEvent::Message(m) if !joined_text(m).trim().is_empty() => {
                tail_turn += 1;
            }
            SessionEvent::ToolResult(tr) if !tr.is_error => {
                let body = format_json_body(&tr.output);
                let char_len = body.chars().count();
                let t = tail_turn.max(1);

                // Pass 1: Kildall dead-store elimination on superseded file reads.
                if let Some((path, range)) = call_reads.get(&tr.call_id) {
                    let superseding_turn = latest_full_read
                        .get(path)
                        .filter(|&&(later_ix, _)| later_ix > ev_ix)
                        .map(|&(_, lt)| lt)
                        .or_else(|| {
                            latest_slice_read
                                .get(&(path.clone(), *range))
                                .filter(|&&(later_ix, _)| later_ix > ev_ix)
                                .map(|&(_, lt)| lt)
                        });
                    if let Some(later_turn) = superseding_turn {
                        tr.output = serde_json::Value::String(format!(
                            "[dead-store: earlier read of {path} ({char_len} chars) superseded at ch{chapter:02}\u{b7}{later_turn} \u{2014} run `constant recall {handle} ch{chapter:02} {t} --tools` to inspect]"
                        ));
                        pruned_read_paths.insert(path.clone());
                        superseded_reads += 1;
                        continue;
                    }
                    // If an earlier read of this exact file was dead-store pruned,
                    // keep THIS newest read live so the model always sees one live copy!
                    if pruned_read_paths.contains(path) {
                        continue;
                    }
                }

                // Pass 4: Collapse remaining bulky passing tool outputs.
                if char_len > TRIAGE_PASSING_TOOL_CAP_CHARS {
                    let name = call_names
                        .get(&tr.call_id)
                        .map(String::as_str)
                        .unwrap_or("tool");
                    tr.output = serde_json::Value::String(format!(
                        "[triaged: passing {name} output ({char_len} chars) archived \u{2014} run `constant recall {handle} ch{chapter:02} {t} --tools` to inspect]"
                    ));
                    triaged_tools += 1;
                }
            }
            SessionEvent::ToolResult(tr) if tr.is_error => {
                // Pass 3: Fold ALREADY-RESOLVED errors in the tail and clear
                // `is_error` so downstream readers (Severed, Frenzy, Compaction
                // Spine) never mistake a fixed error for a live failure (F-014b).
                if let Some(&(_, pass_turn)) = call_sigs
                    .get(&tr.call_id)
                    .and_then(|sig| latest_passing_sig.get(sig))
                    .filter(|&&(pass_ix, _)| pass_ix > ev_ix)
                {
                    let body = format_json_body(&tr.output);
                    let char_len = body.chars().count();
                    tr.is_error = false;
                    resolved_errors += 1;
                    if char_len > TRIAGE_PASSING_TOOL_CAP_CHARS {
                        let name = call_names
                            .get(&tr.call_id)
                            .map(String::as_str)
                            .unwrap_or("tool");
                        let t = tail_turn.max(1);
                        tr.output = serde_json::Value::String(format!(
                            "[resolved: {name} failure ({char_len} chars) fixed by passing run at ch{chapter:02}\u{b7}{pass_turn} \u{2014} run `constant recall {handle} ch{chapter:02} {t} --tools` to inspect]"
                        ));
                    }
                }
            }
            _ => {}
        }
    }

    // Partition earlier turns into pinned constraints vs filed index entries.
    let mut pinned_rows: Vec<(usize, String)> = Vec::new();
    let mut toc_rows: Vec<(usize, &str, &str)> = Vec::new();
    for (n, role, text) in &turns[..tail_start] {
        if pinned_rows.len() < MAX_PINNED_TURNS && is_constraint_turn(*n, role, text) {
            pinned_rows.push((*n, clip_block(text.trim(), PINNED_TURN_CLIP_CHARS)));
        } else {
            toc_rows.push((*n, role.as_str(), text.as_str()));
        }
    }

    let stats = RenderStats {
        verbatim: turns.len() - tail_start,
        indexed: toc_rows.len(),
        pinned: pinned_rows.len(),
        triaged_tools,
        superseded_reads,
        resolved_errors,
    };

    let mut events: Vec<SessionEvent> = Vec::with_capacity(tail.len() + 4);
    if !pinned_rows.is_empty() {
        let mut block = String::from(
            "[constant: pinned constraints & decisions \u{2014} preserved verbatim from earlier turns]\n",
        );
        for (n, text) in &pinned_rows {
            block.push_str(&format!("[ch{chapter:02}\u{b7}{n} user] {text}\n"));
        }
        events.push(synthetic_user(block.trim_end()));
    }
    if !earlier_errors.is_empty() {
        let mut block = String::from(
            "[constant: earlier tool failures \u{2014} preserved verbatim for debugging continuity]\n",
        );
        for (n, name, body) in &earlier_errors {
            block.push_str(&format!("[ch{chapter:02}\u{b7}{n} error:{name}] {body}\n"));
        }
        events.push(synthetic_user(block.trim_end()));
    }
    if !toc_rows.is_empty() {
        let mut toc = String::from(
            "[constant: index of filed turns \u{2014} retrieve verbatim with `constant recall`]\n",
        );
        for (n, role, text) in &toc_rows {
            toc.push_str(&format!(
                "ch{chapter:02}\u{b7}{n}  {role}\u{2192} {}\n",
                preview(text, 88)
            ));
        }
        events.push(synthetic_user(toc.trim_end()));
    }
    events.extend(tail);

    if let Some((name, from_label, to_label, anchor)) = arrival {
        let mut note = String::new();
        if stats.pinned > 0 {
            note.push_str(&format!(
                "{} load-bearing earlier user constraint turn(s) are PINNED verbatim at the top.\n",
                stats.pinned
            ));
        }
        if stats.superseded_reads > 0 {
            note.push_str(&format!(
                "{} superseded duplicate file read(s) were pruned (newest read kept live; earlier reads recallable).\n",
                stats.superseded_reads
            ));
        }
        if stats.resolved_errors > 0 {
            note.push_str(&format!(
                "{} already-resolved earlier tool error(s) were folded (unresolved errors stayed verbatim).\n",
                stats.resolved_errors
            ));
        }
        if stats.triaged_tools > 0 {
            note.push_str(&format!(
                "{} bulky passing tool output(s) were collapsed into recall pointers (failing tools stayed verbatim).\n",
                stats.triaged_tools
            ));
        }
        if stats.indexed > 0 {
            note.push_str(&format!(
                "{} earlier turns are FILED in Constant's Dry Master \u{2014} read any turn or tool output back verbatim:\n\
                 \u{a0}\u{a0}\u{a0} constant recall {handle} ch{chapter:02} <turn or range> [--tools]\n",
                stats.indexed
            ));
        } else if stats.triaged_tools > 0 {
            note.push_str(&format!(
                "Inspect any archived tool output verbatim with:\n\
                 \u{a0}\u{a0}\u{a0} constant recall {handle} ch{chapter:02} <turn> --tools\n"
            ));
        } else {
            note.push_str("The whole conversation above is verbatim.\n");
        }
        let card = arrival_card(name, handle, chapter, from_label, to_label, anchor, &note);
        events.push(synthetic_user(&card));
    }

    session.events = events;
    stats
}

/// Compile the typed anti-compaction triage view for `constant carry --render triage`.
#[allow(clippy::too_many_arguments)]
pub fn render_triage(
    session: &mut UniversalSession,
    handle: &str,
    name: &str,
    chapter: u32,
    from_label: &str,
    to_label: &str,
    anchor: Option<&str>,
    tail_budget_chars: usize,
) -> RenderStats {
    apply_triage(
        session,
        handle,
        chapter,
        tail_budget_chars,
        Some((name, from_label, to_label, anchor)),
    )
}

/// Compile the typed anti-compaction triage view for headless `constant ask` /
/// `constant replay` (omits the human handover arrival card).
pub fn render_triage_consult(
    session: &mut UniversalSession,
    handle: &str,
    chapter: u32,
    tail_budget_chars: usize,
) -> RenderStats {
    apply_triage(session, handle, chapter, tail_budget_chars, None)
}

/// Epistemic toxicity / Frenzy telemetry computed deterministically from a
/// sealed Dry Master (zero LLM calls).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct SessionFrenzyMetrics {
    pub score: u8,
    pub total_turns: usize,
    pub assistant_turns: usize,
    pub unresolved_errors: usize,
    pub resolved_errors: usize,
    pub superseded_reads: usize,
    pub severed_strip_pct: u8,
}

/// Extract every genuinely UNRESOLVED failing tool result across the ENTIRE
/// session (both pre-tail AND tail), excluding any failure superseded by a
/// later passing run of the same normalized action signature (F-014b).
pub(crate) fn unresolved_live_errors(session: &UniversalSession) -> Vec<(usize, String, String)> {
    use std::collections::HashMap;

    let mut call_names: HashMap<String, String> = HashMap::new();
    let mut call_sigs: HashMap<String, String> = HashMap::new();
    let mut latest_passing_sig: HashMap<String, usize> = HashMap::new();

    for (ev_ix, event) in session.events.iter().enumerate() {
        match event {
            SessionEvent::ToolCall(tc) => {
                call_names.insert(tc.call_id.clone(), tc.name.clone());
                if let Some(sig) = extract_action_signature(tc) {
                    call_sigs.insert(tc.call_id.clone(), sig);
                }
            }
            SessionEvent::ToolResult(tr) if !tr.is_error => {
                if let Some(sig) = call_sigs.get(&tr.call_id) {
                    latest_passing_sig.insert(sig.clone(), ev_ix);
                }
            }
            _ => {}
        }
    }

    let mut out = Vec::new();
    let mut turn_num = 0usize;
    for (ev_ix, event) in session.events.iter().enumerate() {
        match event {
            SessionEvent::Message(m) if !joined_text(m).trim().is_empty() => {
                turn_num += 1;
            }
            SessionEvent::ToolResult(tr) if tr.is_error => {
                let is_resolved = call_sigs
                    .get(&tr.call_id)
                    .and_then(|sig| latest_passing_sig.get(sig))
                    .is_some_and(|&pass_ix| pass_ix > ev_ix);
                if is_resolved {
                    continue;
                }
                let body = format_json_body(&tr.output);
                let trimmed = body.trim();
                if trimmed.is_empty() || trimmed.starts_with("[constant:") || trimmed.starts_with("[resolved:") {
                    continue;
                }
                let name = call_names
                    .get(&tr.call_id)
                    .cloned()
                    .unwrap_or_else(|| "tool".to_string());
                out.push((turn_num.max(1), name, trimmed.to_string()));
            }
            _ => {}
        }
    }
    out
}

/// Compute non-mutating Frenzy / Reasoning-Fixation risk metrics on a Dry Master.
pub fn session_frenzy_metrics(session: &UniversalSession) -> SessionFrenzyMetrics {
    let turns = message_turns(session);
    let total_turns = turns.len();
    let assistant_turns = turns.iter().filter(|(_, r, _)| r == "assistant").count();
    let full_chars = rendered_char_size(session);

    let mut triaged = session.clone();
    let t_stats = render_triage_consult(&mut triaged, "audit", 1, TAIL_BUDGET_CHARS);
    // Count ALL unresolved live errors across the full session (both pre-tail
    // and tail), never missing pre-tail failures or counting resolved ones (F-014b).
    let unresolved_errors = unresolved_live_errors(session).len();

    let mut severed = session.clone();
    let _ = render_severed_consult(&mut severed, "audit", 1);
    let sev_chars = rendered_char_size(&severed);
    let severed_strip_pct = (full_chars.saturating_sub(sev_chars) * 100)
        .checked_div(full_chars)
        .map_or(0, |v| v.min(100) as u8);

    // Weighted deterministic score (0..=100):
    // - unresolved live errors weigh heavily (up to 45)
    // - dead-store re-reads indicate circling (up to 25)
    // - long assistant prose ratio indicates narrative fixation (up to 30)
    let err_pts = (unresolved_errors.min(3) * 15) as u8;
    let read_pts = (t_stats.superseded_reads.min(5) * 5) as u8;
    let bloat_pts = if total_turns >= 8 {
        ((assistant_turns.min(15)) * 2).min(30) as u8
    } else {
        0
    };
    let score = err_pts
        .saturating_add(read_pts)
        .saturating_add(bloat_pts)
        .min(100);

    SessionFrenzyMetrics {
        score,
        total_turns,
        assistant_turns,
        unresolved_errors,
        resolved_errors: t_stats.resolved_errors,
        superseded_reads: t_stats.superseded_reads,
        severed_strip_pct,
    }
}

/// Core A.T. Field / Severed Innie projection:
/// strips 100% of prior assistant rationalizations and dead-end chatter while
/// preserving Turn 1's root goal, pinned user constraints, unresolved failing
/// tool outputs, and recall coordinates to the full Dry Master.
fn apply_severed(
    session: &mut UniversalSession,
    handle: &str,
    chapter: u32,
    arrival: Option<(&str, &str, &str, Option<&str>)>,
) -> RenderStats {
    let turns = message_turns(session);
    if turns.is_empty() {
        return RenderStats::default();
    }

    // Run non-mutating triage v2 on a clone for resolved/superseded telemetry.
    let mut triaged = session.clone();
    let t_stats = apply_triage(&mut triaged, handle, chapter, TAIL_BUDGET_CHARS, None);

    // Isolate genuine unresolved live errors across the FULL session (both
    // pre-tail and tail), keeping the 3 most recent and never resurrecting
    // resolved errors (F-014b).
    let mut live_errors: Vec<(usize, String, String)> = Vec::new();
    for (turn, label, raw_body) in unresolved_live_errors(session).into_iter().rev().take(3) {
        let mut clipped: String = raw_body.chars().take(900).collect();
        if raw_body.chars().count() > 900 {
            clipped.push_str("\n...[clipped; recall verbatim from Dry Master]...");
        }
        live_errors.push((turn, label, clipped));
    }
    live_errors.reverse();

    let mut pinned_constraints: Vec<(usize, String)> = Vec::new();
    for (num, role, text) in turns.iter().skip(1) {
        if role == "user" && is_constraint_turn(*num, role, text) {
            let mut clipped: String = text.trim().chars().take(PINNED_TURN_CLIP_CHARS).collect();
            if text.trim().chars().count() > PINNED_TURN_CLIP_CHARS {
                clipped.push('\u{2026}');
            }
            pinned_constraints.push((*num, clipped));
            if pinned_constraints.len() >= MAX_PINNED_TURNS {
                break;
            }
        }
    }

    let total_turns = turns.len();
    let kept_user_turns = 1 + pinned_constraints.len();
    let stripped_turns = total_turns.saturating_sub(kept_user_turns);

    let mut body = String::new();
    body.push_str(&format!(
        "[constant: severed innie \u{b7} {handle} ch{chapter:02}]\n\
         A.T. Field isolation active: {stripped_turns} prior turns (including all prior assistant \
         hypotheses and rationalizations) were intentionally severed to prevent Reasoning Fixation.\n\
         Solve strictly from the root goal, user constraints, live errors, and the working tree below.\n\
         If you ever need archived context: constant recall {handle} ch{chapter:02} 1-{total_turns} [--tools]\n"
    ));

    if let Some((num, _role, text)) = turns.first() {
        body.push_str(&format!("\n## Root Goal (Turn {num})\n{}\n", text.trim()));
    }

    if !pinned_constraints.is_empty() {
        body.push_str("\n## User Constraints (Verbatim)\n");
        for (num, text) in &pinned_constraints {
            body.push_str(&format!("- [T{num}] {text}\n"));
        }
    }

    if !live_errors.is_empty() {
        body.push_str("\n## Unresolved Live Errors\n");
        for (turn, label, err) in &live_errors {
            body.push_str(&format!("### [T{turn} {label}]\n{err}\n"));
        }
    }

    let mut events = vec![synthetic_user(&body)];
    if let Some((name, from_label, to_label, anchor)) = arrival {
        let note = format!(
            "Severed projection: {stripped_turns} prior turns severed; {} constraint(s) and {} live error(s) pinned.\n\
             Inspect any archived turn verbatim with:\n\
             \u{a0}\u{a0}\u{a0} constant recall {handle} ch{chapter:02} <turn or range> [--tools]\n",
            pinned_constraints.len(),
            live_errors.len()
        );
        events.push(synthetic_user(&arrival_card(
            name, handle, chapter, from_label, to_label, anchor, &note,
        )));
    }

    session.events = events;
    RenderStats {
        verbatim: kept_user_turns,
        indexed: stripped_turns,
        pinned: pinned_constraints.len(),
        triaged_tools: t_stats.triaged_tools,
        superseded_reads: t_stats.superseded_reads,
        resolved_errors: t_stats.resolved_errors,
    }
}

/// Compile the Severed Innie view for `constant carry --render severed`.
#[allow(clippy::too_many_arguments)]
pub fn render_severed(
    session: &mut UniversalSession,
    handle: &str,
    name: &str,
    chapter: u32,
    from_label: &str,
    to_label: &str,
    anchor: Option<&str>,
) -> RenderStats {
    apply_severed(
        session,
        handle,
        chapter,
        Some((name, from_label, to_label, anchor)),
    )
}

/// Compile the Severed Innie view for headless `constant ask --sever` /
/// `constant replay --compare-renders full,triage,severed`.
pub fn render_severed_consult(
    session: &mut UniversalSession,
    handle: &str,
    chapter: u32,
) -> RenderStats {
    apply_severed(session, handle, chapter, None)
}

/// The "[constant: taking over]" handover card the arriving mind reads. Shared
/// by [`render_paged`] and [`render_delta`] so the two cards can never drift.
#[allow(clippy::too_many_arguments)]
fn arrival_card(
    name: &str,
    handle: &str,
    chapter: u32,
    from_label: &str,
    to_label: &str,
    anchor: Option<&str>,
    index_note: &str,
) -> String {
    format!(
        "[constant: taking over]\n\
         You are {to_label}, continuing the conversation \u{201c}{name}\u{201d} ({handle}), \
         chapter {chapter}, taking over from {from_label}.\n\
         {anchor_line}\
         {index_note}\
         Verify state before acting; the working tree is the source of truth.",
        anchor_line = match anchor {
            Some(a) => format!("REPO: {a}\n"),
            None => String::new(),
        },
    )
}

/// Build a session holding ONLY the foreign segment to APPEND to a runtime's
/// existing projection on a return-switch: the turns at/after `already_present`
/// (a 0-based turn count, in [`message_turns`] order) plus a fresh arrival card.
///
/// The returning mind's own earlier turns stay in its native projection,
/// byte-for-byte — this is just what happened elsewhere while it was away, so
/// the new turns are recent and kept VERBATIM (never indexed). Returns `None`
/// when there is nothing new (`already_present` is at or past the last turn).
#[allow(clippy::too_many_arguments)]
pub fn render_delta(
    source: &UniversalSession,
    already_present: usize,
    handle: &str,
    name: &str,
    chapter: u32,
    from_label: &str,
    to_label: &str,
    anchor: Option<&str>,
) -> Option<UniversalSession> {
    let turns = message_turns(source);
    if already_present >= turns.len() {
        return None;
    }
    let new_count = turns.len() - already_present;

    // Every original event from the first NEW turn onward (tool/reasoning events
    // riding between kept turns stay interleaved, same rule as the paged tail).
    let cut = nth_turn_event_index(source, already_present);
    let mut events: Vec<SessionEvent> = source.events[cut..].to_vec();

    let index_note = format!(
        "The {new_count} turn{s} above {are} what happened in {from_label} while you \
         were away \u{2014} verbatim and complete; everything before them is your own \
         prior thread, untouched.\n",
        s = if new_count == 1 { "" } else { "s" },
        are = if new_count == 1 { "is" } else { "are" },
    );
    let card = arrival_card(name, handle, chapter, from_label, to_label, anchor, &index_note);
    events.push(synthetic_user(&card));

    let mut delta = UniversalSession::new(source.metadata.session_id.clone());
    delta.metadata = source.metadata.clone();
    delta.events = events;
    Some(delta)
}

/// Event-list index where the (0-based) `turn_ix`-th conversational turn
/// begins; events.len() when past the end.
fn nth_turn_event_index(session: &UniversalSession, turn_ix: usize) -> usize {
    let mut seen = 0usize;
    for (i, event) in session.events.iter().enumerate() {
        if let SessionEvent::Message(message) = event
            && !joined_text(message).trim().is_empty()
        {
            if seen == turn_ix {
                return i;
            }
            seen += 1;
        }
    }
    session.events.len()
}

fn synthetic_user(text: &str) -> SessionEvent {
    SessionEvent::Message(MessageEvent {
        id: None,
        parent_id: None,
        role: "user".to_string(),
        timestamp: None,
        blocks: vec![ContentBlock::text("text", text)],
        metadata: Default::default(),
    })
}

/// One searchable / browsable entry from a dry-master record volume.
///
/// Conversational turns carry `kind = RecordItemKind::Turn` with their exact
/// 1-based `turn` number (identical to [`message_turns`]). Tool calls and
/// results carry the nearest preceding `turn` number (`0` if before turn 1)
/// and a 1-based `tool_seq` within that turn so agents and the explorer can
/// address both prose and tool traffic cleanly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordItemKind {
    Turn,
    ToolCall,
    ToolResult { is_error: bool },
}

#[derive(Clone, Debug)]
pub struct RecordItem {
    pub kind: RecordItemKind,
    /// 1-based conversational turn number (for tool events: nearest preceding turn).
    pub turn: usize,
    /// 1-based tool index within `turn` (0 for conversational turns).
    pub tool_seq: usize,
    /// Role (`user`/`assistant`) or tool name (e.g. `Bash`, `Read`).
    pub label: String,
    /// Full human-readable body (redacted in the dry master).
    pub text: String,
}

fn format_json_body(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(s) => s.clone(),
        other => serde_json::to_string_pretty(other).unwrap_or_else(|_| other.to_string()),
    }
}

/// Walk a record volume in chronological order, yielding every conversational
/// turn plus (when `include_tools` is true) every tool call and tool result,
/// anchored to the exact 1-based turn numbering of [`message_turns`].
pub fn record_items(session: &UniversalSession, include_tools: bool) -> Vec<RecordItem> {
    use std::collections::HashMap;

    let mut call_names: HashMap<&str, &str> = HashMap::new();
    let mut items = Vec::new();
    let mut turn_num = 0usize;
    let mut tool_seq = 0usize;

    for event in &session.events {
        match event {
            SessionEvent::Message(message) => {
                let text = joined_text(message);
                if text.trim().is_empty() {
                    continue;
                }
                turn_num += 1;
                tool_seq = 0;
                items.push(RecordItem {
                    kind: RecordItemKind::Turn,
                    turn: turn_num,
                    tool_seq: 0,
                    label: message.role.clone(),
                    text,
                });
            }
            SessionEvent::ToolCall(call) => {
                call_names.insert(call.call_id.as_str(), call.name.as_str());
                if include_tools {
                    tool_seq += 1;
                    items.push(RecordItem {
                        kind: RecordItemKind::ToolCall,
                        turn: turn_num,
                        tool_seq,
                        label: call.name.clone(),
                        text: format_json_body(&call.arguments),
                    });
                }
            }
            SessionEvent::ToolResult(result) => {
                if include_tools {
                    tool_seq += 1;
                    let name = call_names
                        .get(result.call_id.as_str())
                        .copied()
                        .unwrap_or("tool");
                    items.push(RecordItem {
                        kind: RecordItemKind::ToolResult {
                            is_error: result.is_error,
                        },
                        turn: turn_num,
                        tool_seq,
                        label: name.to_string(),
                        text: format_json_body(&result.output),
                    });
                }
            }
            SessionEvent::Reasoning(_) => {}
        }
    }
    items
}

/// One deterministic lexical search hit inside a record volume.
#[derive(Clone, Debug)]
pub struct SearchHit {
    pub kind: RecordItemKind,
    pub turn: usize,
    pub tool_seq: usize,
    pub label: String,
    pub snippet: String,
}

/// Deterministic, zero-LLM lexical search across a record volume.
/// Parse a user/agent search query into disjunctive normal form (OR of AND-branches).
///
/// - Uppercase standalone `OR` or `|` splits OR-branches:
///   `"zoom OR caption OR music"` -> `[["zoom"], ["caption"], ["music"]]`
///   `"foundry vm OR legal assistant"` -> `[["foundry", "vm"], ["legal", "assistant"]]`
/// - Lowercase `"or"` stays a normal literal search term so English prose queries
///   like `"hit or miss"` keep matching naturally.
/// - Double-quoted segments preserve multi-word phrases:
///   `"\"black screen\" OR \"blank screen\""` -> `[["black screen"], ["blank screen"]]`
pub fn parse_search_query(query: &str) -> Vec<Vec<String>> {
    let mut branches: Vec<Vec<String>> = Vec::new();
    let mut cur_branch: Vec<String> = Vec::new();
    let mut chars = query.chars().peekable();

    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        if ch == '"' {
            chars.next();
            let mut phrase = String::new();
            for c in chars.by_ref() {
                if c == '"' {
                    break;
                }
                phrase.push(c);
            }
            let norm = phrase.trim().to_lowercase();
            if !norm.is_empty() {
                cur_branch.push(norm);
            }
            continue;
        }
        let mut tok = String::new();
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() || c == '"' {
                break;
            }
            tok.push(c);
            chars.next();
        }
        if tok == "OR" || tok == "|" {
            if !cur_branch.is_empty() {
                branches.push(std::mem::take(&mut cur_branch));
            }
        } else if !tok.is_empty() {
            cur_branch.push(tok.to_lowercase());
        }
    }
    if !cur_branch.is_empty() {
        branches.push(cur_branch);
    }
    if branches.is_empty() {
        let fallback = query.trim().to_lowercase();
        if !fallback.is_empty() {
            branches.push(vec![fallback]);
        }
    }
    branches
}

/// Return the first matching term (for snippet centering) if any OR-branch has
/// all of its terms present in `hay_primary_lower` or `hay_secondary_lower`.
pub fn match_query_branches(
    branches: &[Vec<String>],
    hay_primary_lower: &str,
    hay_secondary_lower: &str,
) -> Option<String> {
    for branch in branches {
        if !branch.is_empty()
            && branch
                .iter()
                .all(|t| hay_primary_lower.contains(t.as_str()) || hay_secondary_lower.contains(t.as_str()))
        {
            return branch.first().cloned();
        }
    }
    None
}

/// How a search query matched the returned hits (lossiness / relaxation is
/// always declared explicitly, never silent).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SearchMatchMode {
    /// Every term in at least one query branch matched in the same item.
    AllTerms,
    /// Zero strict all-term hits on a multi-word plain query; automatically fell
    /// back to best partial matches ranked by number of distinct query terms hit.
    RelaxedAny,
}

impl SearchMatchMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AllTerms => "all_terms",
            Self::RelaxedAny => "relaxed_any",
        }
    }
}

/// True when a zero-hit query may safely relax to ranked multi-term best-match:
/// strictly a single plain multi-word branch (no explicit `OR`/`|`, no quotes).
pub fn can_relax_query(raw_query: &str, branches: &[Vec<String>]) -> bool {
    !raw_query.contains('"') && branches.len() == 1 && branches[0].len() >= 2
}

/// Deterministic lexical search over a recorded session, returning the match
/// mode (`AllTerms` or `RelaxedAny` when a multi-word plain query has 0 exact
/// all-term hits and falls back to best partial matches ranked by term coverage).
pub fn search_session_with_mode(
    session: &UniversalSession,
    query: &str,
    include_tools: bool,
    role_filter: Option<&str>,
    limit: usize,
) -> (Vec<SearchHit>, usize, SearchMatchMode) {
    let branches = parse_search_query(query);
    if branches.is_empty() {
        return (Vec::new(), 0, SearchMatchMode::AllTerms);
    }

    let role_want = role_filter.map(|r| r.to_lowercase());
    let items: Vec<_> = record_items(session, include_tools)
        .into_iter()
        .filter(|item| match &role_want {
            None => true,
            Some(want) => matches!(item.kind, RecordItemKind::Turn) && item.label.to_lowercase() == *want,
        })
        .collect();

    let mut hits = Vec::new();
    let mut total = 0usize;

    for item in &items {
        let hay_label = item.label.to_lowercase();
        let hay_text = item.text.to_lowercase();
        let Some(matched_term) = match_query_branches(&branches, &hay_text, &hay_label) else {
            continue;
        };
        total += 1;
        if hits.len() < limit {
            let snippet = match_snippet(&item.text, &matched_term, 140);
            hits.push(SearchHit {
                kind: item.kind.clone(),
                turn: item.turn,
                tool_seq: item.tool_seq,
                label: item.label.clone(),
                snippet,
            });
        }
    }

    if total > 0 || !can_relax_query(query, &branches) {
        return (hits, total, SearchMatchMode::AllTerms);
    }

    // Relaxed best-match fallback for multi-word plain queries with 0 strict hits:
    // rank turns matching the most distinct query terms first (ties chronological).
    let mut unique_terms: Vec<&str> = Vec::new();
    for t in &branches[0] {
        if !unique_terms.contains(&t.as_str()) {
            unique_terms.push(t.as_str());
        }
    }

    let mut scored: Vec<(usize, usize, String)> = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        let hay_label = item.label.to_lowercase();
        let hay_text = item.text.to_lowercase();
        let mut count = 0usize;
        let mut first_hit: Option<&str> = None;
        for &t in &unique_terms {
            if hay_text.contains(t) || hay_label.contains(t) {
                count += 1;
                if first_hit.is_none() {
                    first_hit = Some(t);
                }
            }
        }
        if count > 0
            && let Some(term) = first_hit
        {
            scored.push((count, idx, term.to_string()));
        }
    }

    if scored.is_empty() {
        return (Vec::new(), 0, SearchMatchMode::AllTerms);
    }

    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let total_relaxed = scored.len();
    let relaxed_hits: Vec<SearchHit> = scored
        .into_iter()
        .take(limit)
        .map(|(_, idx, term)| {
            let item = &items[idx];
            SearchHit {
                kind: item.kind.clone(),
                turn: item.turn,
                tool_seq: item.tool_seq,
                label: item.label.clone(),
                snippet: match_snippet(&item.text, &term, 140),
            }
        })
        .collect();

    (relaxed_hits, total_relaxed, SearchMatchMode::RelaxedAny)
}

/// Deterministic lexical search over a recorded session.
///
/// Space-separated terms within a branch must all match (case-insensitively) in
/// either the item's label or body; uppercase `OR` or `|` separates alternative
/// branches, and double quotes preserve exact phrases. Multi-word plain queries
/// with 0 exact hits automatically fall back to ranked partial matches.
pub fn search_session(
    session: &UniversalSession,
    query: &str,
    include_tools: bool,
    role_filter: Option<&str>,
    limit: usize,
) -> (Vec<SearchHit>, usize) {
    let (hits, total, _) =
        search_session_with_mode(session, query, include_tools, role_filter, limit);
    (hits, total)
}

/// Unwrap Antigravity's outer `<USER_REQUEST>...</USER_REQUEST>` envelope
/// strictly for display snippets without altering stored Dry Master turns.
pub(crate) fn unwrap_antigravity_request(text: &str) -> Option<&str> {
    let trimmed = text.trim_start();
    let rest = trimmed.strip_prefix("<USER_REQUEST>")?;
    let end = rest.find("</USER_REQUEST>")?;
    let inner = rest[..end].trim();
    (!inner.is_empty()).then_some(inner)
}

/// Extract a clean one-line snippet centered near the first match of `needle`
/// (case-insensitive), falling back to [`preview`] when the match was in the
/// item's label rather than its body.
fn match_snippet(text: &str, needle_lower: &str, max_chars: usize) -> String {
    let display = unwrap_antigravity_request(text)
        .filter(|inner| inner.to_lowercase().contains(needle_lower))
        .unwrap_or(text);
    let flat: String = display
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let lower = flat.to_lowercase();
    let Some(byte_pos) = lower.find(needle_lower) else {
        return preview(&flat, max_chars);
    };
    let chars: Vec<char> = flat.chars().collect();
    if chars.len() <= max_chars {
        return flat;
    }
    // Map `byte_pos` in `flat.to_lowercase()` back to the original char index
    // safely — handles case-expanding Unicode scalars like Turkish `'İ'`
    // (U+0130 -> 2 chars) without ever panicking on `&chars[start..end]` (F-019a).
    let mut lower_bytes = 0usize;
    let mut char_pos = chars.len();
    for (ix, &ch) in chars.iter().enumerate() {
        let step: usize = ch.to_lowercase().map(char::len_utf8).sum();
        if byte_pos < lower_bytes + step {
            char_pos = ix;
            break;
        }
        lower_bytes += step;
    }
    let half = max_chars / 3;
    let start = char_pos.saturating_sub(half).min(chars.len());
    let end = start.saturating_add(max_chars).min(chars.len());
    let mut out = String::new();
    if start > 0 {
        out.push('\u{2026}');
    }
    out.extend(&chars[start..end]);
    if end < chars.len() {
        out.push('\u{2026}');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(role: &str, text: &str) -> SessionEvent {
        SessionEvent::Message(MessageEvent {
            id: None,
            parent_id: None,
            role: role.to_string(),
            timestamp: None,
            blocks: vec![ContentBlock::text("text", text)],
            metadata: Default::default(),
        })
    }

    fn session(turn_texts: &[(&str, &str)]) -> UniversalSession {
        let mut s = UniversalSession::new("r-0001".to_string());
        for (role, text) in turn_texts {
            s.events.push(msg(role, text));
        }
        s
    }

    #[test]
    fn turn_numbering_is_stable_and_shared() {
        let s = session(&[
            ("user", "first"),
            ("assistant", "second"),
            ("user", ""), // empty: not a turn
            ("user", "third"),
        ]);
        let turns = message_turns(&s);
        assert_eq!(turns.len(), 3);
        assert_eq!(turns[0], (1, "user".into(), "first".into()));
        assert_eq!(turns[2], (3, "user".into(), "third".into()));
    }

    #[test]
    fn paged_render_files_old_turns_and_keeps_the_tail_verbatim() {
        let long = "x".repeat(400);
        let mut texts: Vec<(String, String)> = Vec::new();
        for i in 0..30 {
            texts.push((
                if i % 2 == 0 { "user" } else { "assistant" }.to_string(),
                format!("turn {i} {long}"),
            ));
        }
        let refs: Vec<(&str, &str)> = texts
            .iter()
            .map(|(r, t)| (r.as_str(), t.as_str()))
            .collect();
        let mut s = session(&refs);

        // Small budget: most turns must be filed, tail stays verbatim.
        let stats = render_paged(&mut s, "cobalt-37", "auth bug", 4, "codex", "claude", None, 3_000);
        assert!(stats.indexed > 0, "nothing was filed");
        assert!(stats.verbatim >= MIN_TAIL_TURNS);
        assert_eq!(stats.indexed + stats.verbatim, 30);

        let turns = message_turns(&s);
        // Layout: index first, tail verbatim, arrival card LAST (the bottom
        // is where claude anchors a resumed session AND the recency edge).
        let last = &turns.last().unwrap().2;
        assert!(last.starts_with("[constant: taking over]"), "no arrival card: {last}");
        assert!(last.contains("constant recall cobalt-37 ch04"));
        let second_last = &turns[turns.len() - 2].2;
        assert!(second_last.starts_with("turn 29"), "tail not verbatim: {second_last}");
        // The index opens the conversation, listing only filed turns.
        assert!(turns[0].2.contains("index of filed turns"));
        assert!(turns[0].2.contains("ch04\u{b7}1  user\u{2192} turn 0"));
        assert!(
            !turns[0].2.contains(&format!("\u{b7}{}  ", stats.indexed + 1)),
            "index leaked a verbatim-tail turn"
        );
    }

    #[test]
    fn render_stats_is_read_only_and_agrees_with_render_paged() {
        let long = "x".repeat(400);
        let mut texts: Vec<(String, String)> = Vec::new();
        for i in 0..30 {
            texts.push((
                if i % 2 == 0 { "user" } else { "assistant" }.to_string(),
                format!("turn {i} {long}"),
            ));
        }
        let refs: Vec<(&str, &str)> = texts
            .iter()
            .map(|(r, t)| (r.as_str(), t.as_str()))
            .collect();

        // render_stats must NOT mutate the session (it's the audit's read-only eye).
        let s = session(&refs);
        let stats = render_stats(&s, 3_000);
        assert_eq!(s.events.len(), 30, "render_stats mutated the session");
        assert_eq!(stats.indexed + stats.verbatim, 30);
        assert!(stats.verbatim >= MIN_TAIL_TURNS);

        // …and it must agree with what the real paged render actually does.
        let mut rendered_session = session(&refs);
        let rendered = render_paged(
            &mut rendered_session,
            "h",
            "n",
            1,
            "codex",
            "claude",
            None,
            3_000,
        );
        assert_eq!(
            (stats.verbatim, stats.indexed),
            (rendered.verbatim, rendered.indexed),
            "audit numbers drifted from the real render"
        );
    }

    #[test]
    fn short_conversations_keep_everything_verbatim() {
        let mut s = session(&[("user", "hi"), ("assistant", "hello")]);
        let stats = render_paged(&mut s, "ash-52", "hi", 1, "codex", "claude", None, TAIL_BUDGET_CHARS);
        assert_eq!(stats.indexed, 0);
        assert_eq!(stats.verbatim, 2);
        // Arrival card at the bottom, no index message.
        let turns = message_turns(&s);
        assert_eq!(turns.len(), 3); // 2 original + arrival
        assert!(turns[2].2.starts_with("[constant: taking over]"));
        assert!(turns[0].2 == "hi", "originals must stay first and verbatim");
        assert!(!turns.iter().any(|(_, _, t)| t.contains("index of filed")));
    }

    #[test]
    fn render_delta_returns_only_new_turns_plus_card() {
        let s = session(&[
            ("user", "one"),
            ("assistant", "two"),
            ("user", "three"),
            ("assistant", "four"),
        ]);
        // 2 turns already in the projection → delta = turns 3 & 4 + arrival card.
        let delta = render_delta(&s, 2, "ash-52", "thread", 3, "codex", "claude", None)
            .expect("delta should exist");
        let turns = message_turns(&delta);
        assert_eq!(turns.len(), 3, "two new turns + the arrival card");
        assert_eq!(turns[0].2, "three");
        assert_eq!(turns[1].2, "four");
        assert!(turns[2].2.starts_with("[constant: taking over]"), "no card: {}", turns[2].2);
        // The card declares the new turns verbatim, never references recall.
        assert!(turns[2].2.contains("while you"));
        assert!(!turns[2].2.contains("constant recall"));
        // Source is untouched (render_delta is non-mutating).
        assert_eq!(message_turns(&s).len(), 4);
        // Nothing new → None.
        assert!(render_delta(&s, 4, "h", "n", 1, "codex", "claude", None).is_none());
        assert!(render_delta(&s, 9, "h", "n", 1, "codex", "claude", None).is_none());
    }

    #[test]
    fn record_items_and_search_anchor_turns_and_tool_events() {
        use super::super::ir::{ToolCallEvent, ToolResultEvent};

        let mut s = session(&[
            ("user", "Why did we reject YAML for config?"),
            ("assistant", "Because of the Norway problem with NO turning into false."),
        ]);
        s.events.push(SessionEvent::ToolCall(ToolCallEvent {
            id: None,
            parent_id: None,
            call_id: "c1".into(),
            name: "Bash".into(),
            timestamp: None,
            arguments: serde_json::json!({"command": "cargo test --quiet"}),
            metadata: Default::default(),
        }));
        s.events.push(SessionEvent::ToolResult(ToolResultEvent {
            id: None,
            parent_id: None,
            call_id: "c1".into(),
            timestamp: None,
            output: serde_json::Value::String("panicked at src/auth.rs:42".into()),
            is_error: true,
            metadata: Default::default(),
        }));
        s.events.push(msg("user", "Great, stick with TOML."));

        let items = record_items(&s, true);
        assert_eq!(items.len(), 5);
        assert_eq!(items[0].turn, 1);
        assert_eq!(items[1].turn, 2);
        assert_eq!(items[2].kind, RecordItemKind::ToolCall);
        assert_eq!(items[2].turn, 2);
        assert_eq!(items[2].tool_seq, 1);
        assert_eq!(items[3].kind, RecordItemKind::ToolResult { is_error: true });
        assert_eq!(items[3].label, "Bash");
        assert_eq!(items[3].turn, 2);
        assert_eq!(items[4].turn, 3);

        // Multi-term prose search matches exact turn without tools.
        let (hits, total) = search_session(&s, "norway false", false, None, 10);
        assert_eq!(total, 1);
        assert_eq!(hits[0].turn, 2);
        assert_eq!(hits[0].kind, RecordItemKind::Turn);

        // Tool search is gated on include_tools.
        let (no_tools, _) = search_session(&s, "panicked auth.rs", false, None, 10);
        assert!(no_tools.is_empty());
        let (with_tools, total_tools) = search_session(&s, "panicked auth.rs", true, None, 10);
        assert_eq!(total_tools, 1);
        assert_eq!(with_tools[0].turn, 2);
        assert_eq!(
            with_tools[0].kind,
            RecordItemKind::ToolResult { is_error: true }
        );
        assert_eq!(with_tools[0].label, "Bash");

        // Role filter restricts strictly to matching turns.
        let (user_only, _) = search_session(&s, "yaml", true, Some("user"), 10);
        assert_eq!(user_only.len(), 1);
        assert_eq!(user_only[0].turn, 1);
        let (asst_only, _) = search_session(&s, "yaml", true, Some("assistant"), 10);
        assert_eq!(asst_only.len(), 0);
    }

    #[test]
    fn triage_pins_constraints_keeps_errors_and_collapses_bulky_passing_tools() {
        use super::super::ir::{ToolCallEvent, ToolResultEvent};

        let pad = "word ".repeat(300); // ~1.5k chars per turn
        let mut s = UniversalSession::new("triage-0001".into());
        // Turn 1: root goal (must be pinned!)
        s.events.push(msg("user", "Build auth retry guard for postgres pool."));
        s.events.push(msg("assistant", &format!("Initial check {pad}")));
        // Turn 3: explicit constraint turn (must be pinned!)
        s.events.push(msg("user", "Constraint: never retry non-idempotent POST writes."));
        // Earlier failing tool result (must be rescued!)
        s.events.push(SessionEvent::ToolCall(ToolCallEvent {
            id: None,
            parent_id: None,
            call_id: "early-err".into(),
            name: "Bash".into(),
            timestamp: None,
            arguments: serde_json::json!({"command": "cargo test"}),
            metadata: Default::default(),
        }));
        s.events.push(SessionEvent::ToolResult(ToolResultEvent {
            id: None,
            parent_id: None,
            call_id: "early-err".into(),
            timestamp: None,
            output: serde_json::Value::String("FAILED: ECONNRESET on port 5432".into()),
            is_error: true,
            metadata: Default::default(),
        }));
        // Filler middle turns so Turn 1 and Turn 3 fall before the verbatim tail.
        for i in 0..8 {
            s.events.push(msg("user", &format!("Status check {i} {pad}")));
            s.events.push(msg("assistant", &format!("Still working {i} {pad}")));
        }
        // Tail: one bulky passing tool output (should triage) + one failing tool (must stay verbatim)
        s.events.push(SessionEvent::ToolCall(ToolCallEvent {
            id: None,
            parent_id: None,
            call_id: "pass-big".into(),
            name: "Read".into(),
            timestamp: None,
            arguments: serde_json::json!({"path": "big.log"}),
            metadata: Default::default(),
        }));
        s.events.push(SessionEvent::ToolResult(ToolResultEvent {
            id: None,
            parent_id: None,
            call_id: "pass-big".into(),
            timestamp: None,
            output: serde_json::Value::String("benign log line\n".repeat(100)),
            is_error: false,
            metadata: Default::default(),
        }));
        s.events.push(SessionEvent::ToolCall(ToolCallEvent {
            id: None,
            parent_id: None,
            call_id: "tail-err".into(),
            name: "Bash".into(),
            timestamp: None,
            arguments: serde_json::json!({"command": "cargo test auth"}),
            metadata: Default::default(),
        }));
        s.events.push(SessionEvent::ToolResult(ToolResultEvent {
            id: None,
            parent_id: None,
            call_id: "tail-err".into(),
            timestamp: None,
            output: serde_json::Value::String("panicked at src/retry.rs:88".into()),
            is_error: true,
            metadata: Default::default(),
        }));
        s.events.push(msg("assistant", "Still seeing panic at src/retry.rs:88."));

        let stats = render_triage(&mut s, "cobalt-37", "auth-guard", 3, "codex", "claude", None, 6_000);
        assert!(stats.pinned >= 2, "root + constraint turns must be pinned: {stats:?}");
        assert!(stats.indexed > 0, "older benign turns should be indexed: {stats:?}");
        assert_eq!(stats.triaged_tools, 1, "bulky passing tool must be triaged");

        let rendered_turns = message_turns(&s);
        let pinned_msg = &rendered_turns[0].2;
        assert!(pinned_msg.starts_with("[constant: pinned constraints"));
        assert!(pinned_msg.contains("Build auth retry guard"));
        assert!(pinned_msg.contains("never retry non-idempotent POST writes"));

        let err_msg = &rendered_turns[1].2;
        assert!(err_msg.starts_with("[constant: earlier tool failures"));
        assert!(err_msg.contains("ECONNRESET on port 5432"));

        // Passing big tool output replaced with recall pointer; failing tool untouched.
        let mut saw_triaged = false;
        let mut saw_verbatim_err = false;
        for ev in &s.events {
            if let SessionEvent::ToolResult(tr) = ev {
                let text = format_json_body(&tr.output);
                if tr.call_id == "pass-big" {
                    assert!(text.contains("[triaged: passing Read output"));
                    assert!(text.contains("constant recall cobalt-37 ch03"));
                    saw_triaged = true;
                }
                if tr.call_id == "tail-err" {
                    assert_eq!(text, "panicked at src/retry.rs:88");
                    saw_verbatim_err = true;
                }
            }
        }
        assert!(saw_triaged && saw_verbatim_err);
    }

    #[test]
    fn triage_v2_prunes_dead_store_reads_and_folds_resolved_errors_while_keeping_live_errors() {
        use super::super::ir::{ToolCallEvent, ToolResultEvent};

        let mut s = UniversalSession::new("triage-v2-0001".into());
        s.events.push(msg("user", "Fix auth middleware and make cargo test green."));
        // Earlier read #1 of src/auth.rs (will be superseded by read #2!)
        s.events.push(SessionEvent::ToolCall(ToolCallEvent {
            id: None,
            parent_id: None,
            call_id: "r1".into(),
            name: "Read".into(),
            timestamp: None,
            arguments: serde_json::json!({"file_path": "src/auth.rs"}),
            metadata: Default::default(),
        }));
        s.events.push(SessionEvent::ToolResult(ToolResultEvent {
            id: None,
            parent_id: None,
            call_id: "r1".into(),
            timestamp: None,
            output: serde_json::Value::String("fn old_auth() { v1 }\n".into()),
            is_error: false,
            metadata: Default::default(),
        }));
        // Earlier failing `cargo test` that WILL be resolved by a later passing `cargo test`!
        s.events.push(SessionEvent::ToolCall(ToolCallEvent {
            id: None,
            parent_id: None,
            call_id: "t1".into(),
            name: "Bash".into(),
            timestamp: None,
            arguments: serde_json::json!({"command": "cargo test"}),
            metadata: Default::default(),
        }));
        s.events.push(SessionEvent::ToolResult(ToolResultEvent {
            id: None,
            parent_id: None,
            call_id: "t1".into(),
            timestamp: None,
            output: serde_json::Value::String("FAILED old assertion line\n".repeat(40)),
            is_error: true,
            metadata: Default::default(),
        }));
        s.events.push(msg("assistant", "Patched src/auth.rs and re-reading + re-testing."));
        // Newer read #2 of src/auth.rs (newest -> stays live!)
        s.events.push(SessionEvent::ToolCall(ToolCallEvent {
            id: None,
            parent_id: None,
            call_id: "r2".into(),
            name: "Read".into(),
            timestamp: None,
            arguments: serde_json::json!({"file_path": "src/auth.rs"}),
            metadata: Default::default(),
        }));
        s.events.push(SessionEvent::ToolResult(ToolResultEvent {
            id: None,
            parent_id: None,
            call_id: "r2".into(),
            timestamp: None,
            output: serde_json::Value::String("fn new_auth() { v2 }\n".into()),
            is_error: false,
            metadata: Default::default(),
        }));
        // Later PASSING `cargo test` resolves `t1`!
        s.events.push(SessionEvent::ToolCall(ToolCallEvent {
            id: None,
            parent_id: None,
            call_id: "t2".into(),
            name: "Bash".into(),
            timestamp: None,
            arguments: serde_json::json!({"command": "cargo test"}),
            metadata: Default::default(),
        }));
        s.events.push(SessionEvent::ToolResult(ToolResultEvent {
            id: None,
            parent_id: None,
            call_id: "t2".into(),
            timestamp: None,
            output: serde_json::Value::String("test result: ok. 10 passed".into()),
            is_error: false,
            metadata: Default::default(),
        }));
        // Live UNRESOLVED lint error -> MUST stay 100% verbatim!
        s.events.push(SessionEvent::ToolCall(ToolCallEvent {
            id: None,
            parent_id: None,
            call_id: "clippy-err".into(),
            name: "Bash".into(),
            timestamp: None,
            arguments: serde_json::json!({"command": "cargo clippy"}),
            metadata: Default::default(),
        }));
        s.events.push(SessionEvent::ToolResult(ToolResultEvent {
            id: None,
            parent_id: None,
            call_id: "clippy-err".into(),
            timestamp: None,
            output: serde_json::Value::String("error: unused mut at src/auth.rs:12\n".repeat(25)),
            is_error: true,
            metadata: Default::default(),
        }));
        s.events.push(msg("assistant", "Tests pass, clippy still failing."));

        let stats = render_triage_consult(&mut s, "cobalt-37", 2, 24_000);
        assert_eq!(stats.superseded_reads, 1, "r1 must be dead-store pruned: {stats:?}");
        assert_eq!(stats.resolved_errors, 1, "t1 must be folded as resolved: {stats:?}");

        for ev in &s.events {
            if let SessionEvent::ToolResult(tr) = ev {
                let text = format_json_body(&tr.output);
                match tr.call_id.as_str() {
                    "r1" => assert!(text.contains("[dead-store: earlier read of src/auth.rs"), "got {text}"),
                    "r2" => assert_eq!(text, "fn new_auth() { v2 }\n"),
                    "t1" => assert!(text.contains("[resolved: Bash failure"), "got {text}"),
                    "clippy-err" => assert!(text.contains("unused mut at src/auth.rs:12")),
                    _ => {}
                }
            }
        }
    }

    #[test]
    fn search_query_parser_and_lexical_or_branches() {
        assert_eq!(
            parse_search_query("zoom OR caption OR music"),
            vec![vec!["zoom"], vec!["caption"], vec!["music"]]
        );
        assert_eq!(
            parse_search_query("foundry vm | \"black screen\""),
            vec![vec!["foundry", "vm"], vec!["black screen"]]
        );
        // Lowercase "or" stays a normal literal word (English prose).
        assert_eq!(
            parse_search_query("hit or miss"),
            vec![vec!["hit", "or", "miss"]]
        );

        let mut s = UniversalSession::new("or-test".to_string());
        s.events.push(msg("user", "Adjust the zoom anchor on clip 1."));
        s.events.push(msg("assistant", "Updated caption timing and voice pacing."));
        s.events.push(msg("user", "Unrelated database migration note."));

        let (hits, total) = search_session(&s, "zoom OR caption OR music", false, None, 10);
        assert_eq!(total, 2, "OR query should match both zoom and caption turns: {hits:?}");
        assert_eq!(hits[0].turn, 1);
        assert_eq!(hits[1].turn, 2);
        assert!(hits[1].snippet.to_lowercase().contains("caption"));

        let (phrase_hits, phrase_total) =
            search_session(&s, "\"voice pacing\" OR \"black screen\"", false, None, 10);
        assert_eq!(phrase_total, 1);
        assert_eq!(phrase_hits[0].turn, 2);
    }

    #[test]
    fn match_snippet_unwraps_antigravity_user_request_envelope() {
        let raw = "<USER_REQUEST>\nDisable checkout retries because timeouts duplicate orders.\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nThe current local time is: 2026-12-15T20:00:00+08:00.\n</ADDITIONAL_METADATA>";
        let s = match_snippet(raw, "checkout", 140);
        assert!(s.contains("Disable checkout retries"), "got: {s}");
        assert!(!s.contains("<USER_REQUEST>"), "wrapper leaked into snippet: {s}");
        assert!(!s.contains("<ADDITIONAL_METADATA>"), "metadata leaked into snippet: {s}");

        // Explicit search for metadata text still falls back to raw text.
        let meta = match_snippet(raw, "2026-12-15", 140);
        assert!(meta.contains("2026-12-15"), "metadata search failed: {meta}");
    }
}
