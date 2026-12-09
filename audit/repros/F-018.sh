#!/usr/bin/env bash
# F-018: constant_dream(mode="verify_engrams") advertised in README/SKILL/schema errors in MCP + Markdown parser breaks on fenced `##` headings
# Exit 0 = invariant holds (fixed), Exit 1 = BUG CONFIRMED
set -euo pipefail
BIN="${CONSTANT_BIN:-$(git rev-parse --show-toplevel)/target/debug/constant}"
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT

export HOME="$SANDBOX/home"
mkdir -p "$HOME" "$SANDBOX/repo"
git -C "$SANDBOX/repo" init -q

cat > "$SANDBOX/repo/CLAUDE.md" <<'MD'
# Top-Level Invariant
NEVER_DROP_THIS_TOP_LEVEL_RULE

## Real Rule One
```bash
## fake heading inside bash code fence
echo ok
```
MD

MCP_OUT="$(python3 - "$BIN" "$SANDBOX/repo" <<'PY'
import json, subprocess, sys
bin_path, repo = sys.argv[1], sys.argv[2]
reqs = [
    {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"audit","version":"1"}}},
    {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"constant_dream","arguments":{"mode":"verify_engrams","repo":repo}}},
    {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"constant_dream","arguments":{"mode":"audit_rules","repo":repo,"rules_file":"CLAUDE.md"}}},
]
p = subprocess.run([bin_path, "mcp"], input="\n".join(json.dumps(r) for r in reqs) + "\n", text=True, capture_output=True, timeout=20)
print(p.stdout)
PY
)"

BROKEN=0
if echo "$MCP_OUT" | grep -q "unknown constant_dream mode\|verify_engrams"; then
  if echo "$MCP_OUT" | grep -q '"isError":true\|"ok": false'; then
    echo "FAIL [F-018a CONFIRMED]: Advertised constant_dream(mode='verify_engrams') rejected with error in MCP!"
    BROKEN=1
  fi
fi
HEADINGS="$(python3 -c '
import json, sys
for line in sys.argv[1].splitlines():
    if not line.strip(): continue
    msg = json.loads(line)
    if msg.get("id") == 3:
        txt = msg["result"]["content"][0]["text"]
        d = json.loads(txt)
        print(json.dumps([s["heading"] for s in d.get("sections", [])]))
' "$MCP_OUT")"
if echo "$HEADINGS" | grep -q "fake heading inside bash code fence"; then
  echo "FAIL [F-018b CONFIRMED]: dream Markdown rule parser split inside fenced bash code block on '## fake heading' (headings=$HEADINGS)!"
  BROKEN=1
fi
if ! echo "$MCP_OUT" | grep -q "NEVER_DROP_THIS_TOP_LEVEL_RULE"; then
  echo "FAIL [F-018c CONFIRMED]: dream Markdown rule parser silently dropped top-level content before first '##' heading!"
  BROKEN=1
fi

if [ "$BROKEN" -eq 1 ]; then
  exit 1
fi
echo "PASS [F-018]: constant_dream supports verify_engrams and Markdown rule parser handles fences & preamble"
exit 0
