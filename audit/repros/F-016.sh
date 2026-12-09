#!/usr/bin/env bash
# F-016: Antigravity & cross-runtime carry/ask gaps: no carry --to agy, unbounded prompt >189KB, opencode ignores --isolate readonly
# Exit 0 = invariant holds (fixed), Exit 1 = BUG CONFIRMED
set -euo pipefail
BIN="${CONSTANT_BIN:-$(git rev-parse --show-toplevel)/target/debug/constant}"
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT

export HOME="$SANDBOX/home"
export CLAUDE_CONFIG_DIR="$HOME/.claude"
mkdir -p "$HOME" "$SANDBOX/repo" "$SANDBOX/bin"
git -C "$SANDBOX/repo" init -q

# Stub agy that records exact stdin byte length to a file
cat > "$SANDBOX/bin/agy" <<SH
#!/usr/bin/env bash
if [ "\${1:-}" = "--version" ]; then echo "1.5.20"; exit 0; fi
wc -c | tr -d ' ' > "$SANDBOX/agy_stdin_bytes.txt"
echo '{"type":"result","conversation_id":"agy-stub-1","status":"SUCCESS","response":"ok"}'
SH
chmod +x "$SANDBOX/bin/agy"

# Build a realistic large session (20 turns with 25KB write_file args = ~300KB even under triage!)
IR="$SANDBOX/big.ir.json"
python3 - "$IR" "$SANDBOX/repo" <<'PY'
import json, sys
p, cwd = sys.argv[1], sys.argv[2]
big_arg = "fn line() {}\n" * 2000  # ~26 KB per ToolCall.arguments
events = [{"kind":"message","role":"user","blocks":[{"kind":"text","text":"Build app"}]}]
for i in range(1, 12):
    events.append({"kind":"tool_call","call_id":f"w{i}","name":"write_file","arguments":{"Path":f"{cwd}/f{i}.rs","Content":big_arg}})
    events.append({"kind":"tool_result","call_id":f"w{i}","is_error":False,"output":"ok"})
    events.append({"kind":"message","role":"assistant","blocks":[{"kind":"text","text":f"Wrote file {i}."}]})
with open(p, "w") as f:
    json.dump({"ir_version":"transession/v1","metadata":{"session_id":"big-agy-1","source_format":"claude","cwd":cwd},"events":events}, f)
PY

REC="$("$BIN" record --session "$IR" --json)"
HANDLE="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["handle"])' "$REC")"

BROKEN=0

# Check A: `constant carry --to antigravity` rejected!
set +e
CARRY_AGY="$("$BIN" carry --session "$HANDLE" --to antigravity --dry-run --json 2>&1)"
CARRY_RC=$?
set -e
if [ "$CARRY_RC" -ne 0 ]; then
  echo "FAIL [F-016a CONFIRMED]: 'constant carry --to antigravity' rejected (rc=$CARRY_RC): $CARRY_AGY"
  BROKEN=1
fi

# Check B: `constant ask --to antigravity --render triage --with-tools` exceeds 189 KB (193536 bytes) unbounded!
set +e
PATH="$SANDBOX/bin:$PATH" "$BIN" ask --session "$HANDLE" --to antigravity --render triage --with-tools --isolate none --question "Handover" --json >/dev/null 2>&1
set -e
STDIN_BYTES="$(cat "$SANDBOX/agy_stdin_bytes.txt" 2>/dev/null || echo 0)"
if [ "$STDIN_BYTES" -gt 189000 ]; then
  echo "FAIL [F-016b CONFIRMED]: 'ask --to antigravity --render triage --with-tools' sent ${STDIN_BYTES} bytes (>189 KB agy truncation ceiling)!"
  BROKEN=1
fi

# Check C: `opencode` ignores --isolate readonly completely!
set +e
DRY_NONE="$("$BIN" ask --session "$HANDLE" --to opencode --isolate none --question "hi" --dry-run --json 2>&1)"
DRY_RO="$("$BIN" ask --session "$HANDLE" --to opencode --isolate readonly --question "hi" --dry-run --json 2>&1)"
set -e
ARGV_NONE="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("target_argv"))' "$DRY_NONE")"
ARGV_RO="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("target_argv"))' "$DRY_RO")"
if [ "$ARGV_NONE" = "$ARGV_RO" ]; then
  echo "FAIL [F-016c CONFIRMED]: 'opencode' --isolate readonly emits identical target_argv ($ARGV_RO) as --isolate none!"
  BROKEN=1
fi

if [ "$BROKEN" -eq 1 ]; then
  exit 1
fi
echo "PASS [F-016]: carry --to agy works, prompt stays under 189KB ($STDIN_BYTES B), and opencode honors readonly"
exit 0
