#!/usr/bin/env bash
# F-012: trail.jsonl torn-line concatenation drops new records + purge leaves plaintext in SQLite WAL/DB + dry-run creates dirs
# Exit 0 = invariant holds (fixed), Exit 1 = BUG CONFIRMED
set -euo pipefail
BIN="${CONSTANT_BIN:-$(git rev-parse --show-toplevel)/target/debug/constant}"
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT

export HOME="$SANDBOX/home"
mkdir -p "$HOME/.constant" "$SANDBOX/repo"

BROKEN=0

# Test A: Torn prefix (no trailing newline) in trail.jsonl glues next record and drops it silently!
printf '{"ts":1,"conversation":"torn-1"' > "$HOME/.constant/trail.jsonl"
SRC1="$SANDBOX/s1.ir.json"
cat > "$SRC1" <<JSON
{"ir_version":"transession/v1","metadata":{"session_id":"glued-conv-1","source_format":"claude","cwd":"$SANDBOX/repo"},"events":[{"kind":"message","role":"user","blocks":[{"kind":"text","text":"CANARY_GLUED_RECORD"}]}]}
JSON
REC1="$("$BIN" record --session "$SRC1" --json)"
H1="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["handle"])' "$REC1")"
TRAIL_OUT="$("$BIN" trail --all --plain)"
if ! echo "$TRAIL_OUT" | grep -Fq "$H1"; then
  echo "FAIL [F-012a CONFIRMED]: Torn line without newline in trail.jsonl silently concatenated & dropped new record 'glued-conv-1' ($H1)!"
  BROKEN=1
fi

# Test B: Plaintext canary survives `constant purge` inside index.sqlite / index.sqlite-wal!
rm -rf "$HOME/.constant"
SRC2="$SANDBOX/s2.ir.json"
cat > "$SRC2" <<JSON
{"ir_version":"transession/v1","metadata":{"session_id":"purge-leak-1","source_format":"claude","cwd":"$SANDBOX/repo"},"events":[{"kind":"message","role":"user","blocks":[{"kind":"text","text":"COMPLIANCE_CANARY_MUST_BE_EXPUNGED_98765"}]}]}
JSON
REC2="$("$BIN" record --session "$SRC2" --json)"
H2="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["handle"])' "$REC2")"
"$BIN" index --json >/dev/null
"$BIN" purge "$H2" --json >/dev/null
if grep -aFq "COMPLIANCE_CANARY_MUST_BE_EXPUNGED_98765" "$HOME/.constant/index.sqlite" "$HOME/.constant/index.sqlite-wal" 2>/dev/null; then
  echo "FAIL [F-012b CONFIRMED]: Purged plaintext canary still readable verbatim in index.sqlite / index.sqlite-wal!"
  BROKEN=1
fi

# Test C: `constant purge --dry-run` creates snapshot directory on disk when missing!
SRC3="$SANDBOX/s3.ir.json"
cat > "$SRC3" <<JSON
{"ir_version":"transession/v1","metadata":{"session_id":"dryrun-mkdir-1","source_format":"claude","cwd":"$SANDBOX/repo"},"events":[{"kind":"message","role":"user","blocks":[{"kind":"text","text":"dry run check"}]}]}
JSON
REC3="$("$BIN" record --session "$SRC3" --json)"
H3="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["handle"])' "$REC3")"
rm -rf "$HOME/.constant/snapshots/dryrun-mkdir-1"
"$BIN" purge "$H3" --dry-run --json >/dev/null
if [ -d "$HOME/.constant/snapshots/dryrun-mkdir-1" ]; then
  echo "FAIL [F-012c CONFIRMED]: 'constant purge --dry-run' mutated disk by recreating ~/.constant/snapshots/dryrun-mkdir-1!"
  BROKEN=1
fi

if [ "$BROKEN" -eq 1 ]; then
  exit 1
fi
echo "PASS [F-012]: Torn trail tail handled, purge expunged SQLite bytes, dry-run made zero disk changes"
exit 0
