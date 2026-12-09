#!/usr/bin/env bash
# F-015: Scar harvester misattributes edit_file/MCP failures to stale edited files, leaks abs home paths into chip.json, and resurrects OVERRULED scars!
# Exit 0 = invariant holds (fixed), Exit 1 = BUG CONFIRMED
set -euo pipefail
BIN="${CONSTANT_BIN:-$(git rev-parse --show-toplevel)/target/debug/constant}"
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT

export HOME="$SANDBOX/home"
mkdir -p "$HOME" "$SANDBOX/repo"
git -C "$SANDBOX/repo" init -q
echo "# Vision" > "$SANDBOX/repo/VISION.md"

IR="$SANDBOX/noisy.ir.json"
python3 - "$IR" "$SANDBOX/repo" <<'PY'
import json, sys
p, cwd = sys.argv[1], sys.argv[2]
doc = {
    "ir_version": "transession/v1",
    "metadata": {"session_id": "noisy-scar-1", "source_format": "antigravity", "cwd": cwd},
    "events": [
        {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Update vision"}]},
        {"kind":"tool_call","call_id":"e1","name":"edit_file","arguments":{"Path":f"{cwd}/VISION.md","Target":"old","Replacement":"new"}},
        {"kind":"tool_result","call_id":"e1","is_error":False,"output":"ok"},
        # Unrelated edit_file typo + MCP failure + cd /abs/path failure:
        {"kind":"tool_call","call_id":"e2","name":"edit_file","arguments":{"Path":f"{cwd}/VISION.md","Target":"missing","Replacement":"x"}},
        {"kind":"tool_result","call_id":"e2","is_error":True,"output":"Encountered error: target content not found in the file"},
        {"kind":"tool_call","call_id":"e3","name":"edit_file","arguments":{"Path":f"{cwd}/VISION.md","Target":"new","Replacement":"new2"}},
        {"kind":"tool_result","call_id":"e3","is_error":False,"output":"ok"},
        {"kind":"tool_call","call_id":"c1","name":"run_command","arguments":{"CommandLine":f"cd {cwd} && false"}},
        {"kind":"tool_result","call_id":"c1","is_error":True,"output":"exit status 1"},
        {"kind":"tool_call","call_id":"e4","name":"edit_file","arguments":{"Path":f"{cwd}/VISION.md","Target":"new2","Replacement":"new3"}},
        {"kind":"tool_result","call_id":"e4","is_error":False,"output":"ok"},
        {"kind":"tool_call","call_id":"c2","name":"run_command","arguments":{"CommandLine":f"cd {cwd} && true"}},
        {"kind":"tool_result","call_id":"c2","is_error":False,"output":"ok"},
        {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Done"}]}
    ]
}
with open(p, "w") as f:
    json.dump(doc, f)
PY

"$BIN" record --session "$IR" --json >/dev/null
ENG1="$("$BIN" engrams list --repo "$SANDBOX/repo" --json)"

BROKEN=0
if echo "$ENG1" | grep -q "target content not found"; then
  echo "FAIL [F-015a CONFIRMED]: Trivial 'edit_file target content not found' typo harvested as a permanent Scar!"
  BROKEN=1
fi

"$BIN" chip sync --repo "$SANDBOX/repo" --json >/dev/null || true
if [ -f "$SANDBOX/repo/.constant/chip.json" ] && grep -Fq "$SANDBOX/repo" "$SANDBOX/repo/.constant/chip.json"; then
  echo "FAIL [F-015b CONFIRMED]: Local absolute path '$SANDBOX/repo' leaked into git-committed .constant/chip.json via command_family!"
  BROKEN=1
fi

# Test C: Overrule an engram, then re-harvest -> check if it resurrects back to GOOD_LAW!
FIRST_ID="$(python3 -c 'import json,sys; es=json.loads(sys.argv[1])["engrams"]; print(es[0]["id"] if es else "")' "$ENG1")"
if [ -n "$FIRST_ID" ]; then
  "$BIN" engrams overrule "$FIRST_ID" --reason "wrong scar" --json >/dev/null
  "$BIN" engrams harvest --repo "$SANDBOX/repo" --json >/dev/null
  ENG2="$("$BIN" engrams list --repo "$SANDBOX/repo" --json)"
  STATUS_AFTER="$(python3 -c 'import json,sys; es=json.loads(sys.argv[1])["engrams"]; m=[e["status"] for e in es if e["id"]==sys.argv[2]]; print(m[0] if m else "")' "$ENG2" "$FIRST_ID")"
  if [ "$STATUS_AFTER" = "good_law" ] || [ "$STATUS_AFTER" = "GOOD_LAW" ]; then
    echo "FAIL [F-015c CONFIRMED]: Re-harvesting RESURRECTED overruled engram '$FIRST_ID' from overruled back to $STATUS_AFTER!"
    BROKEN=1
  fi
fi

if [ "$BROKEN" -eq 1 ]; then
  exit 1
fi
echo "PASS [F-015]: Scar harvester filtered edit typos, scrubbed local paths, and respected OVERRULED status"
exit 0
