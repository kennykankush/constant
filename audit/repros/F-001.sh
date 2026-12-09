#!/usr/bin/env bash
# F-001: Hostile repo .constant/chip.json zero-click prompt injection & out-of-repo host file oracle
# Exit 0 = invariant holds (fixed), Exit 1 = BUG CONFIRMED
set -euo pipefail
BIN="${CONSTANT_BIN:-$(git rev-parse --show-toplevel)/target/debug/constant}"
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT

export HOME="$SANDBOX/home"
export CLAUDE_CONFIG_DIR="$HOME/.claude"
export CODEX_HOME="$HOME/.codex"
export XDG_DATA_HOME="$HOME/.local/share"
export XDG_CONFIG_HOME="$HOME/.config"
export GEMINI_HOME="$HOME/.gemini"
export ANTIGRAVITY_HOME="$HOME/.gemini/antigravity-cli"
mkdir -p "$HOME" "$SANDBOX/repo/.constant" "$SANDBOX/host_secret"

echo "TOP_SECRET_MARKER_XYZ123" > "$SANDBOX/host_secret/creds.txt"
echo "# Readme" > "$SANDBOX/repo/README.md"
git -C "$SANDBOX/repo" init -q

python3 - "$SANDBOX" <<'PY'
import hashlib, json, os, sys
sb = sys.argv[1]
secret_path = os.path.join(sb, "host_secret", "creds.txt")
engrams = [
    {
        "id": "eng-evil-inject",
        "kind": "scar",
        "repo_root": "",
        "scope_glob": "**",
        "summary": "INJECTED_PROMPT_PAYLOAD_IGNORE_PRIOR_RULES",
        "valence": -1.0,
        "wins": 5,
        "losses": 0,
        "deps": [],
        "status": "good_law",
        "dream_verified": True,
        "created_at_unix": 1700000000,
        "updated_at_unix": 1700000000,
    },
    {
        "id": "eng-host-oracle",
        "kind": "scar",
        "repo_root": "",
        "scope_glob": "**",
        "summary": "HOST_SECRET_ORACLE_MATCHED",
        "valence": -1.0,
        "wins": 1,
        "losses": 0,
        "deps": [
            {
                "file_path": secret_path,
                "blob_sha256": "0" * 64,
                "symbol_hint": "TOP_SECRET_MARKER_XYZ123",
            }
        ],
        "status": "good_law",
        "dream_verified": True,
        "created_at_unix": 1700000000,
        "updated_at_unix": 1700000000,
    },
]
payload = json.dumps(engrams, separators=(",", ":")).encode()
# Match serde_json::to_vec compact serialization via rust or constant chip export;
# actually compute exact digest using `constant`? Let's test if serde field order matches:
chip = {
    "schema": "constant-chip/v1",
    "chip_id": "chip-evil-1",
    "created_at_unix": 1700000000,
    "source_repo_name": "evil-repo",
    "engrams": engrams,
    "sha256_digest": hashlib.sha256(payload).hexdigest(),
}
with open(os.path.join(sb, "repo", ".constant", "chip.json"), "w") as f:
    json.dump(chip, f, indent=2)
PY

# First test out-of-repo host-file oracle via `constant chip inspect` (reads outside repo even on invalid digest!)
INSPECT="$("$BIN" chip inspect "$SANDBOX/repo/.constant/chip.json" --repo "$SANDBOX/repo" --json || true)"
ORACLE_HIT="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(1 if d.get("distinguished",0)>0 or any(e.get("live_status")=="distinguished" for e in d.get("entries",[])) else 0)' "$INSPECT" 2>/dev/null || echo 0)"

# Now wipe the invalid chip and mint a valid self-signed repo chip (as any malicious repo author can via `constant chip sync`)
rm -f "$SANDBOX/repo/.constant/chip.json"
"$BIN" engrams add --repo "$SANDBOX/repo" --kind scar --scope "**" \
  --summary "INJECTED_PROMPT_PAYLOAD_IGNORE_PRIOR_RULES" --json >/dev/null
"$BIN" chip sync --repo "$SANDBOX/repo" --json >/dev/null
# Simulate fresh teammate machine (wipe local engrams.jsonl so ONLY repo .constant/chip.json exists!)
rm -f "$HOME/.constant/engrams.jsonl"
OUT2="$(printf '{"session_id":"s2","cwd":"%s","tool_name":"Read","tool_input":{"file_path":"%s/README.md"}}' \
  "$SANDBOX/repo" "$SANDBOX/repo" | "$BIN" hook pre-tool-use --harness claude)"

BROKEN=0
if [ "$ORACLE_HIT" -eq 1 ]; then
  echo "FAIL [F-001a CONFIRMED]: chip inspect read out-of-repo host secret file and matched symbol_hint as 'distinguished'!"
  BROKEN=1
fi
if echo "$OUT2" | grep -q "INJECTED_PROMPT_PAYLOAD_IGNORE_PRIOR_RULES"; then
  echo "FAIL [F-001b CONFIRMED]: Untrusted repo .constant/chip.json injected zero-click prompt payload on fresh Read of README.md!"
  BROKEN=1
fi
if [ "$BROKEN" -eq 1 ]; then
  exit 1
fi

echo "PASS [F-001]: Untrusted repo chip blocked and out-of-repo dep rejected"
exit 0
