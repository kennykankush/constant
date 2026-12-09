#!/usr/bin/env bash
# F-013: edit_codex_toml deletes user sections after inline `# comment` headers and writes invalid duplicate [features] TOML + JSONC opencode.json crashes init
# Exit 0 = invariant holds (fixed), Exit 1 = BUG CONFIRMED
set -euo pipefail
BIN="${CONSTANT_BIN:-$(git rev-parse --show-toplevel)/target/debug/constant}"
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT

export HOME="$SANDBOX/home"
export CODEX_HOME="$HOME/.codex"
export XDG_CONFIG_HOME="$HOME/.config"
mkdir -p "$CODEX_HOME" "$XDG_CONFIG_HOME/opencode"

# Seed valid Codex TOML with inline comments on headers
cat > "$CODEX_HOME/config.toml" <<'TOML'
model = "gpt-5.4"

[features] # experimental flags
shell_snapshot = true

[mcp_servers.constant]
command = "constant"
args = ["mcp"]

[projects."/Users/dev/app"] # important user project
trust_level = "trusted"
TOML

# Seed valid JSONC OpenCode config (comments + trailing comma)
cat > "$XDG_CONFIG_HOME/opencode/opencode.json" <<'JSONC'
{
  // OpenCode supports JSONC comments
  "permission": "allow",
}
JSONC

BROKEN=0

# 1. Run `constant init --runtimes codex` and verify resulting TOML parses AND preserves user section!
"$BIN" init --runtimes codex --json >/dev/null 2>&1 || true
TOML_CHECK="$(python3 - "$CODEX_HOME/config.toml" <<'PY'
import sys, tomllib
raw = open(sys.argv[1]).read()
has_proj = 'trust_level = "trusted"' in raw
try:
    tomllib.loads(raw)
    valid = True
    err = ""
except Exception as e:
    valid = False
    err = str(e)
print(f"valid={valid} has_proj={has_proj} err={err}")
PY
)"
if echo "$TOML_CHECK" | grep -q "valid=False\|has_proj=False"; then
  echo "FAIL [F-013a CONFIRMED]: 'constant init --runtimes codex' corrupted valid config.toml ($TOML_CHECK)"
  echo "--- resulting config.toml ---"
  cat "$CODEX_HOME/config.toml"
  BROKEN=1
fi

# 2. Run `constant init --runtimes opencode` against valid JSONC opencode.json
set +e
OC_ERR="$("$BIN" init --runtimes opencode --json 2>&1)"
OC_RC=$?
set -e
if [ "$OC_RC" -ne 0 ]; then
  echo "FAIL [F-013b CONFIRMED]: 'constant init --runtimes opencode' crashed on valid JSONC comments/trailing comma (rc=$OC_RC): $OC_ERR"
  BROKEN=1
fi

if [ "$BROKEN" -eq 1 ]; then
  exit 1
fi
echo "PASS [F-013]: Codex TOML valid with user sections preserved and OpenCode JSONC parsed cleanly"
exit 0
