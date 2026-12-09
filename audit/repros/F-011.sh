#!/usr/bin/env bash
# F-011: Unlocked RMW concurrency races: parallel `unpack` duplicate rows + parallel `--once` unlock double-spend
# Exit 0 = invariant holds (fixed), Exit 1 = BUG CONFIRMED
set -euo pipefail
BIN="${CONSTANT_BIN:-$(git rev-parse --show-toplevel)/target/debug/constant}"
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT

export HOME="$SANDBOX/home"
mkdir -p "$HOME" "$SANDBOX/repo/tests"
git -C "$SANDBOX/repo" init -q
echo "assert True" > "$SANDBOX/repo/tests/unit.py"

# Test A: Parallel `constant unpack` of identical pack file -> unlocked read in import_rows duplicates rows
SRC="$SANDBOX/s.ir.json"
cat > "$SRC" <<JSON
{"ir_version":"transession/v1","metadata":{"session_id":"race-pack-1","source_format":"claude","cwd":"$SANDBOX/repo"},"events":[{"kind":"message","role":"user","blocks":[{"kind":"text","text":"pack race"}]}]}
JSON
"$BIN" record --session "$SRC" --json >/dev/null
HANDLE="$(python3 -c 'import json; print(json.loads(open("'"$HOME/.constant/trail.jsonl"'").readline())["handle"])')"
PACK="$SANDBOX/test.pack.json"
"$BIN" pack "$HANDLE" --out "$PACK" >/dev/null

# Fresh HOME for concurrent unpack
export HOME="$SANDBOX/home2"
mkdir -p "$HOME"
"$BIN" unpack "$PACK" >/dev/null 2>&1 &
P1=$!
"$BIN" unpack "$PACK" >/dev/null 2>&1 &
P2=$!
"$BIN" unpack "$PACK" >/dev/null 2>&1 &
P3=$!
"$BIN" unpack "$PACK" >/dev/null 2>&1 &
P4=$!
wait $P1 $P2 $P3 $P4 || true

ROWS="$(wc -l < "$HOME/.constant/trail.jsonl" | tr -d ' ')"

# Test B: Parallel `--once` unlock double-spend across 8 concurrent PreToolUse calls
"$BIN" policy --protect-tests on --json >/dev/null
(cd "$SANDBOX/repo" && "$BIN" unlock "tests/unit.py" --once --json >/dev/null)
ALLOWED=0
for attempt in 1 2 3 4 5 6 7 8; do
  (
    set +e
    printf '{"session_id":"s-%s","cwd":"%s","tool_name":"Edit","tool_input":{"file_path":"%s/tests/unit.py"}}' \
      "$attempt" "$SANDBOX/repo" "$SANDBOX/repo" | "$BIN" hook pre-tool-use --harness claude >/dev/null 2>&1
    echo $? > "$SANDBOX/rc-$attempt"
  ) &
done
wait
for attempt in 1 2 3 4 5 6 7 8; do
  if [ "$(cat "$SANDBOX/rc-$attempt")" = "0" ]; then
    ALLOWED=$((ALLOWED + 1))
  fi
done

BROKEN=0
if [ "$ROWS" -gt 1 ]; then
  echo "FAIL [F-011a CONFIRMED]: 4 concurrent identical 'constant unpack' runs wrote $ROWS duplicate ledger rows (expected 1)!"
  BROKEN=1
fi
if [ "$ALLOWED" -gt 1 ]; then
  echo "FAIL [F-011b CONFIRMED]: Single-use '--once' unlock allowed $ALLOWED/8 concurrent test edits (TOCTOU double-spend)!"
  BROKEN=1
fi
if [ "$BROKEN" -eq 1 ]; then
  exit 1
fi
echo "PASS [F-011]: Concurrent unpack ($ROWS row) and --once unlock ($ALLOWED allowed) held"
exit 0
