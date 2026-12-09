#!/usr/bin/env bash
# F-014: Codex codec hardcodes is_error=false on all tool outputs + apply_severed/frenzy invert resolved vs unresolved errors
# Exit 0 = invariant holds (fixed), Exit 1 = BUG CONFIRMED
set -euo pipefail
BIN="${CONSTANT_BIN:-$(git rev-parse --show-toplevel)/target/debug/constant}"
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT

export HOME="$SANDBOX/home"
export CODEX_HOME="$HOME/.codex"
export CLAUDE_CONFIG_DIR="$HOME/.claude"
mkdir -p "$CODEX_HOME/sessions/2026/12/08" "$SANDBOX/repo"

BROKEN=0

# Test A: Codex rollout with failing exec_command (exit code 101 + panic > 400 chars)
ROLLOUT="$CODEX_HOME/sessions/2026/12/08/rollout-2026-12-08T00-00-00-33333333-3333-4333-8333-333333333333.jsonl"
python3 - "$ROLLOUT" "$SANDBOX/repo" <<'PY'
import json, sys
p, cwd = sys.argv[1], sys.argv[2]
fail_out = "Exit code: 101\nthread 'main' panicked at src/auth.rs:42: assertion failed\n" + ("stack frame detail line\n" * 25)
rows = [
    {"type":"session_meta","payload":{"id":"33333333-3333-4333-8333-333333333333","cwd":cwd,"timestamp":"2026-12-08T00:00:00Z"}},
    {"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Fix failing cargo test"}]}},
    {"type":"response_item","payload":{"type":"function_call","name":"exec_command","arguments":json.dumps({"cmd":"cargo test"}),"call_id":"call_1"}},
    {"type":"response_item","payload":{"type":"function_call_output","call_id":"call_1","output":fail_out}},
    {"type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Still investigating."}]}},
]
with open(p, "w") as f:
    for r in rows:
        f.write(json.dumps(r) + "\n")
PY

REC="$("$BIN" record --session "$ROLLOUT" --json)"
H_CODEX="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["handle"])' "$REC")"
AUDIT_CODEX="$("$BIN" audit "$H_CODEX" --json)"
UNRES_CODEX="$(python3 -c '
import json, sys
d = json.loads(sys.argv[1])
def find_frenzy(obj):
    if isinstance(obj, dict):
        if "frenzy" in obj and isinstance(obj["frenzy"], dict):
            return obj["frenzy"]["unresolved_errors"]
        for v in obj.values():
            r = find_frenzy(v)
            if r is not None: return r
    elif isinstance(obj, list):
        for v in obj:
            r = find_frenzy(v)
            if r is not None: return r
    return None
print(find_frenzy(d))
' "$AUDIT_CODEX")"
if [ "$UNRES_CODEX" -eq 0 ]; then
  echo "FAIL [F-014a CONFIRMED]: Codex failing exec_command (Exit code: 101 + panic) recorded with is_error=false -> audit frenzy.unresolved_errors=0!"
  BROKEN=1
fi

# Test B: apply_severed & audit invert errors on a multi-turn session:
# Turn 1-2 has an UNRESOLVED error (pre-tail), Turn 11 has a RESOLVED error fixed at Turn 12 (in tail)
IR="$SANDBOX/invert.ir.json"
python3 - "$IR" "$SANDBOX/repo" <<'PY'
import json, sys
p, cwd = sys.argv[1], sys.argv[2]
events = [
    {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Root goal: fix billing"}]},
    {"kind":"tool_call","call_id":"c_live","name":"Bash","arguments":{"command":"cargo test billing"}},
    {"kind":"tool_result","call_id":"c_live","is_error":True,"output":"LIVE_PRETAIL_FAILURE_CANARY_E0502"},
    {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Seeing billing error."}]},
]
# Push Turn 1-2 out of the 24k verbatim tail
pad = "discussion padding text " * 220
for i in range(3, 12):
    events.append({"kind":"message","role":"user" if i % 2 == 1 else "assistant","blocks":[{"kind":"text","text":f"Turn {i} {pad}"}]})
# In-tail RESOLVED error (>400 chars) + passing retry
events.extend([
    {"kind":"tool_call","call_id":"c_old_fail","name":"Bash","arguments":{"command":"cargo check"}},
    {"kind":"tool_result","call_id":"c_old_fail","is_error":True,"output":"RESOLVED_TAIL_ERROR_CANARY " + ("x" * 500)},
    {"kind":"tool_call","call_id":"c_old_pass","name":"Bash","arguments":{"command":"cargo check"}},
    {"kind":"tool_result","call_id":"c_old_pass","is_error":False,"output":"Finished dev profile"},
    {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"cargo check passes now."}]}
])
with open(p, "w") as f:
    json.dump({"ir_version":"transession/v1","metadata":{"session_id":"invert-err-1","source_format":"claude","cwd":cwd},"events":events}, f)
PY

REC_INV="$("$BIN" record --session "$IR" --json)"
H_INV="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["handle"])' "$REC_INV")"
CARRY_SEV="$("$BIN" carry --session "$H_INV" --to claude --render severed --new --json)"
CLAUDE_OUT="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d.get("target_path") or d.get("path") or d.get("written") or "")' "$CARRY_SEV")"

HAS_LIVE="$(grep -c "LIVE_PRETAIL_FAILURE_CANARY_E0502" "$CLAUDE_OUT" || true)"
HAS_RESOLVED="$(grep -c "resolved:" "$CLAUDE_OUT" || true)"
if [ "$HAS_LIVE" -eq 0 ] || [ "$HAS_RESOLVED" -gt 0 ]; then
  echo "FAIL [F-014b CONFIRMED]: Severed render inverted errors! pre-tail live error present=$HAS_LIVE (expected >=1), folded '[resolved:]' leaked as live error=$HAS_RESOLVED (expected 0)!"
  BROKEN=1
fi

if [ "$BROKEN" -eq 1 ]; then
  exit 1
fi
echo "PASS [F-014]: Codex tool errors detected and Severed preserved live pre-tail errors without resurrecting resolved ones"
exit 0
