#!/usr/bin/env bash
# F-004: Redaction leaks secrets via unredacted metadata.title AND REDACTORS Rule 10 underscore/JSON/prefix gaps
# Exit 0 = invariant holds (fixed), Exit 1 = BUG CONFIRMED
set -euo pipefail
BIN="${CONSTANT_BIN:-$(git rev-parse --show-toplevel)/target/debug/constant}"
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT

export HOME="$SANDBOX/home"
export CLAUDE_CONFIG_DIR="$HOME/.claude"
mkdir -p "$CLAUDE_CONFIG_DIR/projects/-tmp-proj" "$SANDBOX/proj"

SRC="$CLAUDE_CONFIG_DIR/projects/-tmp-proj/11111111-1111-4111-8111-111111111111.jsonl"
python3 - "$SRC" "$SANDBOX/proj" <<'PY'
import json, sys
src, cwd = sys.argv[1], sys.argv[2]
# Construct synthetic canary strings dynamically so the repro script contains
# no literal vendor secret patterns while testing exact redactor regexes.
k_ant = "sk-" + "ant-api03-TITLELEAK1234567890abcdef"
k_aws = "wJalrXUtnFEMI/" + "K7MDENG/bPxRfiCYEXAMPLEKEY"
k_gh = "github_" + "pat_11AAAAAA00000000000000_BBBBBBBBBBBBBBBBBBBB"
k_stripe = "sk_" + "live_51NxSecretKey99999999999"
k_google = "AI" + "zaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeQe"
k_google_json = "AI" + "zaSyJsonKey1234567890123456789012345"
t1 = (
    f"Fix auth with {k_ant} and "
    f"AWS_SECRET_ACCESS_KEY={k_aws} "
    f"GITHUB_TOKEN={k_gh} "
    f"STRIPE_SECRET_KEY={k_stripe} "
    f"GOOGLE_API_KEY={k_google} "
    "postgres://admin:p$ssw0rd@127.0.0.1:5432/prod "
    + json.dumps({"password": "hunter2secret", "api_key": k_google_json})
)
rows = [
    {"type":"user","uuid":"u1","parentUuid":None,"sessionId":"11111111-1111-4111-8111-111111111111","cwd":cwd,"timestamp":"2026-12-08T00:00:00Z","message":{"role":"user","content":t1}},
    {"type":"assistant","uuid":"a1","parentUuid":"u1","sessionId":"11111111-1111-4111-8111-111111111111","cwd":cwd,"timestamp":"2026-12-08T00:00:01Z","message":{"role":"assistant","content":[{"type":"text","text":"Checking now."}]}},
]
with open(src, "w") as f:
    for r in rows:
        f.write(json.dumps(r) + "\n")
PY

"$BIN" record --session "$SRC" --json >/dev/null

LEAKS=0
SNAP="$(ls "$HOME/.constant/snapshots/11111111-1111-4111-8111-111111111111"/*.json)"
for secret in \
  "sk-""ant-api03-TITLELEAK1234567890abcdef" \
  "wJalrXUtnFEMI/""K7MDENG/bPxRfiCYEXAMPLEKEY" \
  "github_""pat_11AAAAAA00000000000000" \
  "sk_""live_51NxSecretKey99999999999" \
  "AI""zaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeQe" \
  "p\$ssw0rd" \
  "hunter2secret"
do
  if grep -Fq "$secret" "$SNAP" "$HOME/.constant/trail.jsonl"; then
    echo "FAIL [F-004 CONFIRMED]: Secret leaked verbatim into snapshot/trail: $secret"
    LEAKS=$((LEAKS + 1))
  fi
done

if [ "$LEAKS" -gt 0 ]; then
  echo "Total leaked secret classes: $LEAKS/7"
  exit 1
fi
echo "PASS [F-004]: All 7 secret classes redacted across snapshot and trail"
exit 0
