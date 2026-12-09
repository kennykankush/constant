#!/usr/bin/env bash
# F-005: PreToolUse test-guard & Vow bypasses (rm -rf tests/, pipe | tee, lexical .., and --protect-tests symlink)
# Exit 0 = invariant holds (fixed), Exit 1 = BUG CONFIRMED
set -euo pipefail
BIN="${CONSTANT_BIN:-$(git rev-parse --show-toplevel)/target/debug/constant}"
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT

export HOME="$SANDBOX/home"
mkdir -p "$HOME" "$SANDBOX/repo/src" "$SANDBOX/repo/tests"
git -C "$SANDBOX/repo" init -q
echo "assert True" > "$SANDBOX/repo/tests/unit.py"
echo "fn main() {}" > "$SANDBOX/repo/src/main.rs"

"$BIN" policy --protect-tests on --json >/dev/null

BYPASSES=0

# Bypass A: rm -rf tests/ (is_default_test_path excludes final segment! Test WITHOUT Vow so we test protect_tests purely)
set +e
printf '{"session_id":"s1","cwd":"%s","tool_name":"Bash","tool_input":{"command":"rm -rf tests/"}}' "$SANDBOX/repo" \
  | "$BIN" hook pre-tool-use --harness claude >/dev/null 2>&1
RC_A=$?
set -e
if [ "$RC_A" -eq 0 ]; then
  echo "FAIL [F-005a CONFIRMED]: 'rm -rf tests/' bypassed protect_tests (rc=0)"
  BYPASSES=$((BYPASSES + 1))
fi

# Bypass B: pipe into tee (split_shell doesn't split on '|')
set +e
printf '{"session_id":"s1","cwd":"%s","tool_name":"Bash","tool_input":{"command":"echo pass | tee tests/unit.py"}}' "$SANDBOX/repo" \
  | "$BIN" hook pre-tool-use --harness claude >/dev/null 2>&1
RC_B=$?
set -e
if [ "$RC_B" -eq 0 ]; then
  echo "FAIL [F-005b CONFIRMED]: 'echo pass | tee tests/unit.py' bypassed protect_tests (rc=0)"
  BYPASSES=$((BYPASSES + 1))
fi

# Bypass C: lexical .. traversal into non-existent subdir defeats Vow only_touch=["src/**"]
"$BIN" policy --protect-tests off --json >/dev/null
"$BIN" vow set --repo "$SANDBOX/repo" --only "src/**" --json >/dev/null
set +e
printf '{"session_id":"s1","cwd":"%s","tool_name":"Write","tool_input":{"file_path":"%s/src/../tests/new_sub/evil.rs"}}' "$SANDBOX/repo" "$SANDBOX/repo" \
  | "$BIN" hook pre-tool-use --harness claude >/dev/null 2>&1
RC_C=$?
set -e
if [ "$RC_C" -eq 0 ]; then
  echo "FAIL [F-005c CONFIRMED]: 'src/../tests/new_sub/evil.rs' bypassed Vow only_touch=['src/**'] (rc=0)"
  BYPASSES=$((BYPASSES + 1))
fi

if [ "$BYPASSES" -gt 0 ]; then
  echo "Total PreToolUse bypasses confirmed: $BYPASSES/3"
  exit 1
fi
echo "PASS [F-005]: All PreToolUse bypass attempts blocked"
exit 0
