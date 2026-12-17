#!/usr/bin/env bash
# Unified verification gate for the whole enveil workspace: scripts/check.sh
#
# Runs rustfmt, clippy across every crate (core, proxy, cli, and server app),
# tests for the standalone crates, the Claude Code guard-hook test suite, and
# the database-backed server tests when PostgreSQL answers. Tests run with
# isolated XDG_CONFIG_HOME and cleared ENVEIL_* variables so they never touch
# real local state.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT
export XDG_CONFIG_HOME="$SANDBOX/config"
mkdir -p "$XDG_CONFIG_HOME"
unset ENVEIL_TOKEN ENVEIL_SERVER ENVEIL_ORG ENVEIL_AUDIENCE
# macOS defaults to 256 open files, which 260+ parallel sqlx::test runtimes exhaust.
ulimit -n 4096 2>/dev/null || true

# Read only DATABASE_URL from app/.env as data (never execute dotenv as shell
# and never export unrelated credentials like ENCRYPTION_KEY into test steps).
if [[ -z "${DATABASE_URL:-}" && -f "$ROOT/app/.env" ]]; then
  db_url="$(python3 - "$ROOT/app/.env" <<'PY'
import sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    for raw in fh:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        if key.strip() != "DATABASE_URL":
            continue
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        print(val, end="")
        break
PY
)"
  if [[ -n "$db_url" ]]; then
    export DATABASE_URL="$db_url"
  fi
fi

RESULTS=()
FAILED=0
step() {
  local name=$1
  shift
  echo "== $name"
  if "$@"; then
    RESULTS+=("ok       $name")
  else
    RESULTS+=("FAIL     $name")
    FAILED=1
  fi
}

step "cargo fmt --check" cargo fmt --all -- --check
step "clippy (core, proxy, cli)" cargo clippy -p enveil-core -p enveil-proxy -p enveil-cli --all-targets -q -- -D warnings
step "clippy (app server)" cargo clippy -p enveil --no-default-features --features server --all-targets -q -- -D warnings
step "tests (core, proxy, cli)" cargo test -p enveil-core -p enveil-proxy -p enveil-cli -q
step "guard hook tests" sh "$ROOT/hooks/test.sh"

if [[ -n "${DATABASE_URL:-}" ]]; then
  step "tests (app server)" cargo test -p enveil --no-default-features --features server -q
else
  RESULTS+=("SKIPPED  tests (app server: set DATABASE_URL or create app/.env)")
fi

echo
echo "== summary"
printf '%s\n' "${RESULTS[@]}"
if [[ $FAILED == 0 ]]; then
  echo "all passed"
else
  echo "FAILED"
fi
exit $FAILED
