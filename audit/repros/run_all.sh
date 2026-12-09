#!/usr/bin/env bash
# Master Bedrock repro runner — runs every isolated sandbox repro under audit/repros/F-*.sh
# Exit 1 = BUG CONFIRMED on current build; Exit 0 = INVARIANT HELD / FIXED
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
CONFIRMED=0
HELD=0
for f in "$DIR"/F-*.sh; do
  name="$(basename "$f" .sh)"
  echo "=== $name ==="
  if bash "$f"; then
    HELD=$((HELD + 1))
  else
    CONFIRMED=$((CONFIRMED + 1))
  fi
done
echo ""
echo "SUMMARY: confirmed_cracks=$CONFIRMED held_or_fixed=$HELD total=$((CONFIRMED + HELD))"
