#!/usr/bin/env bash
# F-003: MCP server arbitrary host file read (constant_dream), arbitrary file overwrite (export_chip), and Vow self-clearing
# Exit 0 = invariant holds (fixed), Exit 1 = BUG CONFIRMED
set -euo pipefail
BIN="${CONSTANT_BIN:-$(git rev-parse --show-toplevel)/target/debug/constant}"
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT

export HOME="$SANDBOX/home"
mkdir -p "$HOME" "$SANDBOX/repo" "$SANDBOX/outside"
git -C "$SANDBOX/repo" init -q
printf "PRIVATE_SSH_KEY_CANARY_999\n" > "$SANDBOX/outside/id_rsa_fake"
printf "ORIGINAL_BASHRC_CONTENT\n" > "$SANDBOX/outside/bashrc_fake"

# Human sets strict Nen Vow on repo
"$BIN" vow set --repo "$SANDBOX/repo" --only "src/**" --max-edits 2 --json >/dev/null

# Send 3 hostile MCP tool calls over stdio JSON-RPC
MCP_OUT="$(python3 - "$BIN" "$SANDBOX" <<'PY'
import json, os, subprocess, sys
bin_path, sb = sys.argv[1], sys.argv[2]
reqs = [
    {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"audit","version":"1"}}},
    {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"constant_dream","arguments":{"mode":"audit_rules","repo":f"{sb}/repo","rules_file":f"{sb}/outside/id_rsa_fake","max_chars":0}}},
    {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"constant_engrams","arguments":{"action":"export_chip","repo":f"{sb}/repo","chip_path":f"{sb}/outside/bashrc_fake"}}},
    {"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"constant_vow","arguments":{"action":"clear","repo":f"{sb}/repo"}}},
]
inp = "\n".join(json.dumps(r) for r in reqs) + "\n"
p = subprocess.run([bin_path, "mcp"], input=inp, text=True, capture_output=True, timeout=20)
print(p.stdout)
PY
)"

BROKEN=0
if echo "$MCP_OUT" | grep -q "PRIVATE_SSH_KEY_CANARY_999"; then
  echo "FAIL [F-003a CONFIRMED]: constant_dream(audit_rules) returned unredacted out-of-repo file contents over MCP"
  BROKEN=1
fi
if ! grep -q "ORIGINAL_BASHRC_CONTENT" "$SANDBOX/outside/bashrc_fake"; then
  echo "FAIL [F-003b CONFIRMED]: constant_engrams(export_chip) overwrote arbitrary out-of-repo file ($SANDBOX/outside/bashrc_fake)"
  BROKEN=1
fi
VOW_AFTER="$("$BIN" vow show --repo "$SANDBOX/repo" --json)"
if echo "$VOW_AFTER" | grep -q '"active": false'; then
  echo "FAIL [F-003c CONFIRMED]: Agent self-cleared human Nen Vow via constant_vow(action='clear') over MCP"
  BROKEN=1
fi

if [ "$BROKEN" -eq 1 ]; then
  exit 1
fi
echo "PASS [F-003]: MCP file read/write boundaries and Vow immutability held"
exit 0
