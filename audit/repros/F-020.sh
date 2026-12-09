#!/usr/bin/env bash
# F-020: Hook signal corruption & discovery hijacks: 'cat majestic.rs' resets anchor, line-429 triggers quota cliff, stderr warning trips loop-breaker, Claude subagent hijack
# Exit 0 = invariant holds (fixed), Exit 1 = BUG CONFIRMED
set -euo pipefail
BIN="${CONSTANT_BIN:-$(git rev-parse --show-toplevel)/target/debug/constant}"
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT

export HOME="$SANDBOX/home"
export CLAUDE_CONFIG_DIR="$HOME/.claude"
mkdir -p "$HOME" "$SANDBOX/repo"
git -C "$SANDBOX/repo" init -q

BROKEN=0

# Test A: Line-429 compiler error trips `[constant:quota-cliff]`!
Q_OUT="$(printf '{"session_id":"s-429","cwd":"%s","tool_name":"Bash","tool_input":{"command":"cargo check"},"error":"error[E0382] at src/foo.rs:429:5 borrow of moved value"}' "$SANDBOX/repo" \
  | "$BIN" hook post-tool-failure --harness claude)"
if echo "$Q_OUT" | grep -q "constant:quota-cliff"; then
  echo "FAIL [F-020a CONFIRMED]: Compiler error on line 429 ('src/foo.rs:429:5') falsely tripped [constant:quota-cliff]!"
  BROKEN=1
fi

# Test B: 3x passing `PostToolUse` with benign compiler warning on `tool_response.stderr` trips `[constant:loop-breaker]`!
for i in 1 2 3; do
  L_OUT="$(printf '{"session_id":"s-warn","cwd":"%s","tool_name":"Bash","tool_input":{"command":"cargo check"},"tool_response":{"exit_code":0,"stderr":"warning: unused variable x"}}' "$SANDBOX/repo" \
    | "$BIN" hook post-tool-use --harness claude)"
done
if echo "$L_OUT" | grep -q "constant:loop-breaker"; then
  echo "FAIL [F-020b CONFIRMED]: 3x passing PostToolUse with benign stderr warnings falsely tripped [constant:loop-breaker]!"
  BROKEN=1
fi

# Test C: `cat majestic.rs` (substring "jest") spoofs `is_verifier_tool_call` and resets unanchored_edits!
"$BIN" policy --anchor-every 2 --json >/dev/null
printf '{"session_id":"s-anc","cwd":"%s","tool_name":"Edit","tool_input":{"file_path":"%s/a.rs"}}' "$SANDBOX/repo" "$SANDBOX/repo" \
  | "$BIN" hook post-tool-use --harness claude >/dev/null
# Run `cat majestic.rs` (NOT a test runner!)
printf '{"session_id":"s-anc","cwd":"%s","tool_name":"Bash","tool_input":{"command":"cat majestic.rs"}}' "$SANDBOX/repo" \
  | "$BIN" hook post-tool-use --harness claude >/dev/null
# Second unanchored edit SHOULD trigger anchor-pulse at anchor_every=2, unless `cat majestic.rs` reset counter to 0!
ANC_OUT="$(printf '{"session_id":"s-anc","cwd":"%s","tool_name":"Edit","tool_input":{"file_path":"%s/b.rs"}}' "$SANDBOX/repo" "$SANDBOX/repo" \
  | "$BIN" hook post-tool-use --harness claude)"
if ! echo "$ANC_OUT" | grep -q "constant:anchor-pulse"; then
  echo "FAIL [F-020c CONFIRMED]: 'cat majestic.rs' (substring 'jest') falsely reset unanchored_edits to 0, suppressing [constant:anchor-pulse]!"
  BROKEN=1
fi

# Test D: Claude active-session discovery hijacks `subagents/agent-*.jsonl` instead of main session!
CANON_REPO="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$SANDBOX/repo")"
SLUG="$(python3 -c 'import re,sys; print(re.sub(r"[^A-Za-z0-9]", "-", sys.argv[1]))' "$CANON_REPO")"
PDIR="$CLAUDE_CONFIG_DIR/projects/$SLUG"
mkdir -p "$PDIR/main-sess-1111/subagents"
MAIN_F="$PDIR/main-sess-1111.jsonl"
SUB_F="$PDIR/main-sess-1111/subagents/agent-sub999.jsonl"
printf '{"type":"user","uuid":"u1","sessionId":"main-sess-1111","cwd":"%s","message":{"role":"user","content":"Real main user session"}}\n' "$CANON_REPO" > "$MAIN_F"
sleep 1
printf '{"type":"user","uuid":"u2","sessionId":"main-sess-1111","isSidechain":true,"cwd":"%s","message":{"role":"user","content":"Internal subagent prompt"}}\n' "$CANON_REPO" > "$SUB_F"

SESS_OUT="$("$BIN" relay codex --dry-run --json --cwd "$CANON_REPO" 2>&1 || true)"
if echo "$SESS_OUT" | grep -q "agent-sub999"; then
  echo "FAIL [F-020d CONFIRMED]: Claude discovery hijacked subagent sidechain 'agent-sub999.jsonl' instead of main session!"
  BROKEN=1
fi

if [ "$BROKEN" -eq 1 ]; then
  exit 1
fi
echo "PASS [F-020]: Line-429, stderr warnings, cat majestic.rs, and Claude subagent isolation all held"
exit 0
