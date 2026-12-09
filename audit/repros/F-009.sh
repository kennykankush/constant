#!/usr/bin/env bash
# F-009: Quadratic O(T^2) snapshot + FTS5 blowup from hook stop minting full chapters every turn
# Exit 0 = invariant holds (fixed), Exit 1 = BUG CONFIRMED
set -euo pipefail
BIN="${CONSTANT_BIN:-$(git rev-parse --show-toplevel)/target/debug/constant}"
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT

export HOME="$SANDBOX/home"
export CLAUDE_CONFIG_DIR="$HOME/.claude"
mkdir -p "$CLAUDE_CONFIG_DIR/projects/-tmp-r" "$SANDBOX/repo"
git -C "$SANDBOX/repo" init -q

SRC="$CLAUDE_CONFIG_DIR/projects/-tmp-r/22222222-2222-4222-8222-222222222222.jsonl"

# Simulate 5 normal assistant turns firing `constant hook stop`
for t in 1 2 3 4 5; do
  python3 - "$SRC" "$SANDBOX/repo" "$t" <<'PY'
import json, sys
src, cwd, t = sys.argv[1], sys.argv[2], int(sys.argv[3])
with open(src, "a") as f:
    f.write(json.dumps({
        "type":"user","uuid":f"u{t}","parentUuid":None if t==1 else f"a{t-1}",
        "sessionId":"22222222-2222-4222-8222-222222222222","cwd":cwd,
        "timestamp":f"2026-12-08T00:00:0{t}Z",
        "message":{"role":"user","content":f"Turn {t} UNIQUE_TERM_ALPHA"}
    }) + "\n")
    f.write(json.dumps({
        "type":"assistant","uuid":f"a{t}","parentUuid":f"u{t}",
        "sessionId":"22222222-2222-4222-8222-222222222222","cwd":cwd,
        "timestamp":f"2026-12-08T00:00:1{t}Z",
        "message":{"role":"assistant","content":[{"type":"text","text":f"Reply {t}"}]}
    }) + "\n")
PY
  printf '{"session_id":"22222222-2222-4222-8222-222222222222","cwd":"%s","transcript_path":"%s"}' \
    "$SANDBOX/repo" "$SRC" | "$BIN" hook stop --harness claude >/dev/null
done

SNAP_COUNT="$({ ls "$HOME/.constant/snapshots/22222222-2222-4222-8222-222222222222"/*.json 2>/dev/null || true; } | wc -l | tr -d ' ')"
FTS_ROWS="$(python3 -c 'import sqlite3,os; c=sqlite3.connect(os.path.expanduser("~/.constant/index.sqlite")); print(c.execute("SELECT count(*) FROM entries").fetchone()[0])' 2>/dev/null || echo 0)"
TURN1_DUPES="$(python3 -c 'import sqlite3,os; c=sqlite3.connect(os.path.expanduser("~/.constant/index.sqlite")); print(c.execute("SELECT count(*) FROM entries WHERE text LIKE \"%Turn 1 UNIQUE_TERM_ALPHA%\"").fetchone()[0])' 2>/dev/null || echo 0)"

if [ "$SNAP_COUNT" -ge 5 ] || [ "$TURN1_DUPES" -gt 1 ]; then
  echo "FAIL [F-009 CONFIRMED]: 5 hook-stop turns minted $SNAP_COUNT full snapshots and $FTS_ROWS FTS5 rows (Turn 1 duplicated ${TURN1_DUPES}x!)"
  exit 1
fi
echo "PASS [F-009]: hook stop bounded snapshots ($SNAP_COUNT) and FTS5 Turn-1 rows ($TURN1_DUPES)"
exit 0
