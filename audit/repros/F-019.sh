#!/usr/bin/env bash
# F-019: Deterministic panics & timeout hang: Turkish 'İ' panic in search, UTF-8 panic in apply --receipt, and grandchild stdout hang past --verify-timeout
# Exit 0 = invariant holds (fixed), Exit 1 = BUG CONFIRMED
set -euo pipefail
BIN="${CONSTANT_BIN:-$(git rev-parse --show-toplevel)/target/debug/constant}"
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT

export HOME="$SANDBOX/home"
export CLAUDE_CONFIG_DIR="$HOME/.claude"
mkdir -p "$HOME/.constant/runs/run-utf8" "$SANDBOX/repo" "$SANDBOX/bin"
git -C "$SANDBOX/repo" init -q
git -C "$SANDBOX/repo" config user.email "a@b.c"
git -C "$SANDBOX/repo" config user.name "audit"
echo "hi" > "$SANDBOX/repo/a.txt"
git -C "$SANDBOX/repo" add . && git -C "$SANDBOX/repo" commit -qm init

BROKEN=0

# Panic A: match_snippet panics on Turkish 'İ' (U+0130) expanding to 2 chars on to_lowercase()
IR_UNI="$SANDBOX/uni.ir.json"
python3 - "$IR_UNI" "$SANDBOX/repo" <<'PY'
import json, sys
p, cwd = sys.argv[1], sys.argv[2]
text = ("İ" * 180) + " needle_here"
doc = {"ir_version":"transession/v1","metadata":{"session_id":"uni-panic-1","source_format":"claude","cwd":cwd},"events":[{"kind":"message","role":"user","blocks":[{"kind":"text","text":text}]}]}
with open(p, "w") as f:
    json.dump(doc, f)
PY
REC_U="$("$BIN" record --session "$IR_UNI" --json)"
H_U="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["handle"])' "$REC_U")"
set +e
PANIC_A="$("$BIN" search "$H_U" needle_here 2>&1)"
RC_A=$?
set -e
if [ "$RC_A" -ne 0 ] && echo "$PANIC_A" | grep -qi "panic"; then
  echo "FAIL [F-019a CONFIRMED]: 'constant search' PANICKED on case-expanding Unicode 'İ' (rc=$RC_A):"
  echo "  $(echo "$PANIC_A" | grep -i panic | head -n 2)"
  BROKEN=1
fi

# Panic B: render_cognitive_receipt panics on multibyte UTF-8 patch_sha256 (&s[..10] byte slice!)
mkdir -p "$HOME/.constant/runs/run-utf8/patches"
cat > "$HOME/.constant/runs/run-utf8/patches/00-claude.patch" <<'PATCH'
diff --git a/a.txt b/a.txt
--- a/a.txt
+++ b/a.txt
@@ -1 +1 @@
-hi
+hello
PATCH
cat > "$HOME/.constant/runs/run-utf8/run.json" <<JSON
{
  "schema": "constant-run/v1",
  "run_id": "run-utf8",
  "created_at": "2026-12-08T00:00:00Z",
  "question": "q",
  "cwd": "$SANDBOX/repo",
  "isolation": "worktree",
  "targets": [
    {
      "target": "claude",
      "ok": true,
      "elapsed_ms": 10,
      "answer": "ok",
      "patch_file": "patches/00-claude.patch",
      "patch_sha256": "🔥🔥🔥🔥🔥🔥"
    }
  ]
}
JSON
set +e
PANIC_B="$("$BIN" apply run-utf8 --dir "$SANDBOX/repo" --dry-run --receipt --force 2>&1)"
RC_B=$?
set -e
if [ "$RC_B" -ne 0 ] && echo "$PANIC_B" | grep -qi "panic"; then
  echo "FAIL [F-019b CONFIRMED]: 'constant apply --dry-run --receipt' PANICKED on multibyte UTF-8 slice at runs.rs:592!"
  echo "  $(echo "$PANIC_B" | grep -i panic | head -n 2)"
  BROKEN=1
fi

# Hang C: Surviving grandchild holding stdout open hangs `run_captured` past `--verify-timeout 1`!
cat > "$SANDBOX/bin/claude" <<'SH'
#!/usr/bin/env bash
if [ "${1:-}" = "--version" ]; then echo "2.1.321"; exit 0; fi
cat >/dev/null
echo "ok"
SH
chmod +x "$SANDBOX/bin/claude"

IR_T="$SANDBOX/t.ir.json"
cat > "$IR_T" <<JSON
{"ir_version":"transession/v1","metadata":{"session_id":"timeout-1","source_format":"claude","cwd":"$SANDBOX/repo"},"events":[{"kind":"message","role":"user","blocks":[{"kind":"text","text":"Run"}]}]}
JSON
T0="$(python3 -c 'import time; print(int(time.time()))')"
PATH="$SANDBOX/bin:$PATH" "$BIN" ask --session "$IR_T" --to claude --isolate worktree \
  --verify-cmd 'sleep 5 & echo started; sleep 5' --verify-timeout 1 --question "hi" --json >/dev/null 2>&1 || true
T1="$(python3 -c 'import time; print(int(time.time()))')"
ELAPSED=$((T1 - T0))
if [ "$ELAPSED" -ge 4 ]; then
  echo "FAIL [F-019c CONFIRMED]: '--verify-timeout 1' hung ${ELAPSED}s (expected ~1-2s) because surviving grandchild held stdout pipe open!"
  BROKEN=1
fi

if [ "$BROKEN" -eq 1 ]; then
  exit 1
fi
echo "PASS [F-019]: Unicode search, UTF-8 receipt, and grandchild timeout (${ELAPSED}s) all held"
exit 0
