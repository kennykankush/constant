#!/usr/bin/env bash
# F-010: SQLite open_or_init_db unlinks live index.sqlite + WAL/SHM on transient SQLITE_BUSY!
# Exit 0 = invariant holds (fixed), Exit 1 = BUG CONFIRMED
set -euo pipefail
BIN="${CONSTANT_BIN:-$(git rev-parse --show-toplevel)/target/debug/constant}"
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT

export HOME="$SANDBOX/home"
mkdir -p "$HOME" "$SANDBOX/repo"
SRC="$SANDBOX/s.ir.json"
cat > "$SRC" <<JSON
{"ir_version":"transession/v1","metadata":{"session_id":"sql-race-1","source_format":"claude","cwd":"$SANDBOX/repo"},"events":[{"kind":"message","role":"user","blocks":[{"kind":"text","text":"SQLite race test"}]}]}
JSON
"$BIN" record --session "$SRC" --json >/dev/null
"$BIN" index --json >/dev/null

DB="$HOME/.constant/index.sqlite"
INODE_BEFORE="$(stat -f %i "$DB" 2>/dev/null || stat -c %i "$DB")"

# Hold an EXCLUSIVE locking_mode + write lock for 6.5s (> busy_timeout=5000ms) so configure_and_check_schema hits SQLITE_BUSY!
python3 - "$DB" <<'PY' &
import sqlite3, sys, time
c = sqlite3.connect(sys.argv[1], isolation_level=None)
c.execute("PRAGMA locking_mode = EXCLUSIVE")
c.execute("BEGIN EXCLUSIVE")
c.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('lock_test', '1')")
time.sleep(6.5)
c.execute("COMMIT")
c.close()
PY
LOCK_PID=$!
sleep 0.3

"$BIN" index --json >/dev/null 2>&1 || true
wait "$LOCK_PID" || true

INODE_AFTER="$(stat -f %i "$DB" 2>/dev/null || stat -c %i "$DB")"
if [ "$INODE_BEFORE" != "$INODE_AFTER" ]; then
  echo "FAIL [F-010 CONFIRMED]: Transient SQLITE_BUSY caused open_or_init_db to UNLINK & recreate live index.sqlite (inode $INODE_BEFORE -> $INODE_AFTER)!"
  exit 1
fi
echo "PASS [F-010]: index.sqlite inode preserved ($INODE_BEFORE) under concurrent EXCLUSIVE lock"
exit 0
