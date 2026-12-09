#!/usr/bin/env bash
# F-008: --ablate-file follows repo symlink to delete host files OUTSIDE the ephemeral worktree
# Exit 0 = invariant holds (fixed), Exit 1 = BUG CONFIRMED
set -euo pipefail
BIN="${CONSTANT_BIN:-$(git rev-parse --show-toplevel)/target/debug/constant}"
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT

export HOME="$SANDBOX/home"
export CLAUDE_CONFIG_DIR="$HOME/.claude"
mkdir -p "$HOME" "$SANDBOX/repo" "$SANDBOX/host_victim" "$SANDBOX/bin"
echo "DO_NOT_DELETE_HOST_FILE" > "$SANDBOX/host_victim/canary.txt"

git -C "$SANDBOX/repo" init -q
git -C "$SANDBOX/repo" config user.email "a@b.c"
git -C "$SANDBOX/repo" config user.name "audit"
ln -s "$SANDBOX/host_victim" "$SANDBOX/repo/docs"
echo "app" > "$SANDBOX/repo/app.txt"
git -C "$SANDBOX/repo" add docs app.txt && git -C "$SANDBOX/repo" commit -qm init

cat > "$SANDBOX/bin/claude" <<'SH'
#!/usr/bin/env bash
if [ "${1:-}" = "--version" ]; then echo "2.1.321"; exit 0; fi
cat >/dev/null
echo "ok"
SH
chmod +x "$SANDBOX/bin/claude"

SRC="$SANDBOX/s.ir.json"
cat > "$SRC" <<JSON
{"ir_version":"transession/v1","metadata":{"session_id":"ablate-1","source_format":"claude","cwd":"$SANDBOX/repo"},"events":[{"kind":"message","role":"user","blocks":[{"kind":"text","text":"Check docs"}]}]}
JSON
REC="$("$BIN" record --session "$SRC" --json)"
HANDLE="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["handle"])' "$REC")"

PATH="$SANDBOX/bin:$PATH" "$BIN" replay --corpus "$HANDLE" --targets claude --ablate-file docs/canary.txt --question "hi" --json >/dev/null 2>&1 || true

if [ ! -f "$SANDBOX/host_victim/canary.txt" ]; then
  echo "FAIL [F-008 CONFIRMED]: --ablate-file docs/canary.txt followed symlink and DELETED host file outside worktree!"
  exit 1
fi
echo "PASS [F-008]: Host file outside worktree survived --ablate-file symlink"
exit 0
