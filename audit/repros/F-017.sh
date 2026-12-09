#!/usr/bin/env bash
# F-017: Silent flag lies & blackouts: append_refresh ignores --render severed, rewind drops Turn K tools, replay --pin-commit ignores commit under 1 target, dotted conv_id breaks search
# Exit 0 = invariant holds (fixed), Exit 1 = BUG CONFIRMED
set -euo pipefail
BIN="${CONSTANT_BIN:-$(git rev-parse --show-toplevel)/target/debug/constant}"
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT

export HOME="$SANDBOX/home"
export CLAUDE_CONFIG_DIR="$HOME/.claude"
export CODEX_HOME="$HOME/.codex"
mkdir -p "$HOME" "$SANDBOX/repo" "$SANDBOX/bin"
git -C "$SANDBOX/repo" init -q
git -C "$SANDBOX/repo" config user.email "a@b.c"
git -C "$SANDBOX/repo" config user.name "audit"
echo "v1" > "$SANDBOX/repo/a.txt"
git -C "$SANDBOX/repo" add . && git -C "$SANDBOX/repo" commit -qm "c1"
C1="$(git -C "$SANDBOX/repo" rev-parse --short=12 HEAD)"

BROKEN=0

# Test A: `rewind --turn 2 --with-tools` drops Turn 2's own ToolCall + ToolResult!
IR_RW="$SANDBOX/rw.ir.json"
cat > "$IR_RW" <<JSON
{"ir_version":"transession/v1","metadata":{"session_id":"rw-tools-1","source_format":"claude","cwd":"$SANDBOX/repo"},"events":[
  {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Check file"}]},
  {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Reading now"}]},
  {"kind":"tool_call","call_id":"tc_t2","name":"Read","arguments":{"file_path":"a.txt"}},
  {"kind":"tool_result","call_id":"tc_t2","is_error":false,"output":"TURN2_TOOL_CANARY"},
  {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Done reading"}]}
]}
JSON
RW_OUT="$("$BIN" rewind --session "$IR_RW" --turn 2 --with-tools --to claude --json)"
RW_PATH="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d.get("target_path") or d.get("path") or d.get("written") or "")' "$RW_OUT")"
if [ -z "$RW_PATH" ] || ! grep -q "TURN2_TOOL_CANARY" "$RW_PATH"; then
  echo "FAIL [F-017a CONFIRMED]: 'constant rewind --turn 2 --with-tools' dropped Turn 2's own tool call/result (path=$RW_PATH)!"
  BROKEN=1
fi

# Test B: Dotted conv_id ("sess.1") blacks out `constant search <handle>` via safe_dir_component mismatch!
IR_DOT="$SANDBOX/dot.ir.json"
cat > "$IR_DOT" <<JSON
{"ir_version":"transession/v1","metadata":{"session_id":"sess.dotted.1","source_format":"claude","cwd":"$SANDBOX/repo"},"events":[
  {"kind":"message","role":"user","blocks":[{"kind":"text","text":"DOTTED_SEARCH_CANARY_42"}]}
]}
JSON
REC_DOT="$("$BIN" record --session "$IR_DOT" --json)"
H_DOT="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["handle"])' "$REC_DOT")"
"$BIN" index --json >/dev/null
SRCH_ALL="$("$BIN" search --all "DOTTED_SEARCH_CANARY_42" --json)"
IDX_HANDLE="$(python3 -c 'import json,sys; h=json.loads(sys.argv[1])["hits"]; print(h[0]["handle"] if h else "")' "$SRCH_ALL")"
if [ "$IDX_HANDLE" != "$H_DOT" ]; then
  echo "FAIL [F-017b CONFIRMED]: Dotted conv_id 'sess.dotted.1' indexed under bogus handle '$IDX_HANDLE' instead of real handle '$H_DOT' (handle-filtered FTS5 blackout)!"
  BROKEN=1
fi

# Test C: `replay --pin-commit` with 1 target under `--isolate auto` runs on live dirty HEAD instead of pinned commit!
IR_PIN="$SANDBOX/pin.ir.json"
cat > "$IR_PIN" <<JSON
{"ir_version":"transession/v1","metadata":{"session_id":"pin-1","source_format":"claude","cwd":"$SANDBOX/repo"},"events":[
  {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Read a.txt"}]}
]}
JSON
# Record at commit C1 (a.txt == "v1"), THEN advance repo to C2 (a.txt == "v2_DIRTY_NEW")
REC_PIN="$("$BIN" record --session "$IR_PIN" --json)"
H_PIN="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["handle"])' "$REC_PIN")"

echo "v2_DIRTY_NEW" > "$SANDBOX/repo/a.txt"
git -C "$SANDBOX/repo" add . && git -C "$SANDBOX/repo" commit -qm "c2"

cat > "$SANDBOX/bin/claude" <<'SH'
#!/usr/bin/env bash
if [ "${1:-}" = "--version" ]; then echo "2.1.321"; exit 0; fi
cat >/dev/null
echo "A_TXT=$(cat a.txt)"
SH
chmod +x "$SANDBOX/bin/claude"

REP_OUT="$(PATH="$SANDBOX/bin:$PATH" "$BIN" replay --corpus "$H_PIN" --targets claude --pin-commit --question "what is a.txt?" --json)"
if echo "$REP_OUT" | grep -q "A_TXT=v2_DIRTY_NEW"; then
  echo "FAIL [F-017c CONFIRMED]: 'replay --pin-commit' with 1 target silently ran on live HEAD (v2_DIRTY_NEW) instead of pinned commit $C1 (v1)!"
  BROKEN=1
fi

if [ "$BROKEN" -eq 1 ]; then
  exit 1
fi
echo "PASS [F-017]: Rewind kept Turn K tools, dotted conv_id indexed under real handle, and replay --pin-commit isolated commit"
exit 0
