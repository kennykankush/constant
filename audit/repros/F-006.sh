#!/usr/bin/env bash
# F-006: replay.rs corrupts canonical Dry Master vault by sealing Turn-K truncated slice as new latest chapter
# Exit 0 = invariant holds (fixed), Exit 1 = BUG CONFIRMED
set -euo pipefail
BIN="${CONSTANT_BIN:-$(git rev-parse --show-toplevel)/target/debug/constant}"
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT

export HOME="$SANDBOX/home"
export CLAUDE_CONFIG_DIR="$HOME/.claude"
mkdir -p "$HOME" "$SANDBOX/repo" "$SANDBOX/bin"
git -C "$SANDBOX/repo" init -q
git -C "$SANDBOX/repo" config user.email "a@b.c"
git -C "$SANDBOX/repo" config user.name "audit"
echo "hello" > "$SANDBOX/repo/app.txt"
git -C "$SANDBOX/repo" add . && git -C "$SANDBOX/repo" commit -qm init

# Stub claude binary for isolated replay
cat > "$SANDBOX/bin/claude" <<'SH'
#!/usr/bin/env bash
if [ "${1:-}" = "--version" ]; then echo "2.1.321"; exit 0; fi
cat >/dev/null
echo "Stub replay answer."
SH
chmod +x "$SANDBOX/bin/claude"

SRC="$SANDBOX/six-turns.ir.json"
python3 - "$SRC" "$SANDBOX/repo" <<'PY'
import json, sys
src, cwd = sys.argv[1], sys.argv[2]
doc = {
    "ir_version": "transession/v1",
    "metadata": {"session_id": "replay-corrupt-1", "source_format": "claude", "cwd": cwd},
    "events": [
        {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Turn 1 goal"}]},
        {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Turn 2 reply"}]},
        {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Turn 3 question"}]},
        {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Turn 4 answer"}]},
        {"kind":"message","role":"user","blocks":[{"kind":"text","text":"Turn 5 UNIQUE_CANARY_TURN_FIVE"}]},
        {"kind":"message","role":"assistant","blocks":[{"kind":"text","text":"Turn 6 final"}]},
    ],
}
with open(src, "w") as f:
    json.dump(doc, f)
PY

REC="$("$BIN" record --session "$SRC" --json)"
HANDLE="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["handle"])' "$REC")"

PATH="$SANDBOX/bin:$PATH" "$BIN" replay --corpus "$HANDLE" --turn 2 --targets claude --question "Re-evaluate" --json >/dev/null

# Now recall latest chapter of the original handle!
RECALL="$("$BIN" recall "$HANDLE" --json)"
if ! echo "$RECALL" | grep -q "UNIQUE_CANARY_TURN_FIVE"; then
  echo "FAIL [F-006 CONFIRMED]: replay --turn 2 overwrote latest Dry Master chapter; recall '$HANDLE' lost Turns 3-6!"
  echo "  Snapshots on disk: $(ls "$HOME/.constant/snapshots/replay-corrupt-1/")"
  exit 1
fi
echo "PASS [F-006]: Canonical Dry Master preserved after replay --turn 2"
exit 0
