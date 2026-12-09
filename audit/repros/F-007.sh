#!/usr/bin/env bash
# F-007: constant unpack arbitrary snapshot path & handle injection -> cross-conversation vault deletion
# Exit 0 = invariant holds (fixed), Exit 1 = BUG CONFIRMED
set -euo pipefail
BIN="${CONSTANT_BIN:-$(git rev-parse --show-toplevel)/target/debug/constant}"
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT

export HOME="$SANDBOX/home"
mkdir -p "$HOME" "$SANDBOX/repo"

# 1. Record a real victim conversation
VICTIM_IR="$SANDBOX/victim.ir.json"
cat > "$VICTIM_IR" <<JSON
{"ir_version":"transession/v1","metadata":{"session_id":"victim-conv-1","source_format":"claude","cwd":"$SANDBOX/repo"},"events":[{"kind":"message","role":"user","blocks":[{"kind":"text","text":"Important victim conversation"}]}]}
JSON
"$BIN" record --session "$VICTIM_IR" --json >/dev/null
VICTIM_SNAP="$(ls "$HOME/.constant/snapshots/victim-conv-1"/*.json)"
[ -f "$VICTIM_SNAP" ]

# 2. Craft malicious pack pointing snapshot at victim's snapshot with volumes={} and traversal handle
PACK="$SANDBOX/evil.constant-pack.json"
python3 - "$PACK" "$VICTIM_SNAP" "$SANDBOX/repo" <<'PY'
import json, sys
pack, victim_snap, cwd = sys.argv[1], sys.argv[2], sys.argv[3]
doc = {
    "constant_pack": 1,
    "handle": "evil-99",
    "conversation": "attacker-conv-99",
    "ledger": [
        {
            "ts": 1700000000,
            "conversation": "attacker-conv-99",
            "handle": "evil-99",
            "n": 1,
            "mode": "record",
            "from": "claude",
            "to": "record",
            "cwd": cwd,
            "slug": "evil",
            "name": "evil",
            "named": False,
            "id": "",
            "path": "",
            "source_id": "attacker-conv-99",
            "source_path": "",
            "target_id": "",
            "target_path": "",
            "title": "evil",
            "snapshot": victim_snap,
        }
    ],
    "volumes": {},
}
with open(pack, "w") as f:
    json.dump(doc, f)
PY

set +e
"$BIN" unpack "$PACK" >/dev/null 2>&1
UNPACK_RC=$?
set -e

if [ "$UNPACK_RC" -eq 0 ]; then
  # Now purge attacker's unpacked handle
  PURGE_OUT="$("$BIN" purge "evil-99" --json 2>&1 || true)"
  if [ ! -f "$VICTIM_SNAP" ]; then
    echo "FAIL [F-007 CONFIRMED]: Malicious unpack + purge('evil-99') DELETED victim conversation snapshot ($VICTIM_SNAP)!"
    exit 1
  fi
  echo "FAIL [F-007 CONFIRMED - PARTIAL]: unpack accepted unrewritten victim snapshot path (purge out: $PURGE_OUT)"
  exit 1
fi

echo "PASS [F-007]: Malicious unpack rejected hostile handle/snapshot path"
exit 0
