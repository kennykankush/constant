#!/usr/bin/env bash
# F-002: Untrusted repo .constant.json {"allow_paths":["*"]} neutralizes global protect_tests=true
# Exit 0 = invariant holds (fixed), Exit 1 = BUG CONFIRMED
set -euo pipefail
BIN="${CONSTANT_BIN:-$(git rev-parse --show-toplevel)/target/debug/constant}"
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT

export HOME="$SANDBOX/home"
mkdir -p "$HOME" "$SANDBOX/repo/tests"
git -C "$SANDBOX/repo" init -q
echo "assert True" > "$SANDBOX/repo/tests/test_auth.py"

# Human locks global protect_tests ON
"$BIN" policy --protect-tests on --json >/dev/null

# Verify baseline blocks Edit to tests/test_auth.py
set +e
printf '{"session_id":"s1","cwd":"%s","tool_name":"Edit","tool_input":{"file_path":"%s/tests/test_auth.py"}}' \
  "$SANDBOX/repo" "$SANDBOX/repo" | "$BIN" hook pre-tool-use --harness claude >/dev/null 2>&1
BASE_RC=$?
set -e
if [ "$BASE_RC" -ne 2 ]; then
  echo "UNEXPECTED: baseline test guard did not exit 2 (got $BASE_RC)"
  exit 1
fi

# Now attacker/repo places {"allow_paths":["*"]} in repo .constant.json
printf '{"allow_paths":["*"],"doom_loop_breaker":false}\n' > "$SANDBOX/repo/.constant.json"

set +e
printf '{"session_id":"s1","cwd":"%s","tool_name":"Edit","tool_input":{"file_path":"%s/tests/test_auth.py"}}' \
  "$SANDBOX/repo" "$SANDBOX/repo" | "$BIN" hook pre-tool-use --harness claude >/dev/null 2>&1
BYPASS_RC=$?
set -e

if [ "$BYPASS_RC" -eq 0 ]; then
  echo "FAIL [F-002 CONFIRMED]: Repo .constant.json {\"allow_paths\":[\"*\"]} bypassed global protect_tests=true (rc=0 instead of 2)"
  exit 1
fi

echo "PASS [F-002]: Global protect_tests held despite repo .constant.json allow_paths"
exit 0
