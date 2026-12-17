# Sandbox for the debug CLI: `source scripts/dev-env.sh`
#
# Points this shell at a throwaway XDG_CONFIG_HOME (so proxy-ca and login.lock
# stay isolated), targets a local enveil server on 127.0.0.1:8080, clears
# ENVEIL_TOKEN, and adds `enveil-dev` (debug build). Undo with `enveil-dev-off`.

__enveil_root="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")/.." && pwd)"
__enveil_tmp="${TMPDIR:-/tmp}"
__enveil_sandbox="$(mktemp -d "${__enveil_tmp%/}/enveil-dev.XXXXXX")" || {
  echo "enveil-dev: failed to create sandbox directory" >&2
  unset __enveil_root __enveil_tmp __enveil_sandbox
  return 1
}
unset __enveil_tmp

__enveil_prev_xdg="${XDG_CONFIG_HOME-__UNSET__}"
__enveil_prev_server="${ENVEIL_SERVER-__UNSET__}"
__enveil_prev_token="${ENVEIL_TOKEN-__UNSET__}"
__enveil_prev_org="${ENVEIL_ORG-__UNSET__}"

export XDG_CONFIG_HOME="$__enveil_sandbox/config"
mkdir -p "$XDG_CONFIG_HOME"
export ENVEIL_SERVER="http://127.0.0.1:8080"
unset ENVEIL_TOKEN ENVEIL_ORG

enveil-dev() {
  # Explicit --server ensures an enclosing repo's .enveil.toml cannot point
  # enveil-dev at production.
  cargo run -q --manifest-path "$__enveil_root/Cargo.toml" -p enveil-cli -- --server "$ENVEIL_SERVER" "$@"
}

enveil-dev-off() {
  echo "removing sandbox $__enveil_sandbox"
  rm -rf "$__enveil_sandbox"
  [ "$__enveil_prev_xdg" = "__UNSET__" ] && unset XDG_CONFIG_HOME || export XDG_CONFIG_HOME="$__enveil_prev_xdg"
  [ "$__enveil_prev_server" = "__UNSET__" ] && unset ENVEIL_SERVER || export ENVEIL_SERVER="$__enveil_prev_server"
  [ "$__enveil_prev_token" = "__UNSET__" ] && unset ENVEIL_TOKEN || export ENVEIL_TOKEN="$__enveil_prev_token"
  [ "$__enveil_prev_org" = "__UNSET__" ] && unset ENVEIL_ORG || export ENVEIL_ORG="$__enveil_prev_org"
  unset __enveil_root __enveil_sandbox __enveil_prev_xdg __enveil_prev_server __enveil_prev_token __enveil_prev_org
  unset -f enveil-dev enveil-dev-off
}

echo "enveil sandbox:"
echo "  XDG_CONFIG_HOME=$XDG_CONFIG_HOME   (isolated proxy-ca and login.lock)"
echo "  ENVEIL_SERVER=$ENVEIL_SERVER"
echo "  enveil-dev whoami, enveil-dev list, enveil-dev run --proxy -- <cmd>"
echo "  undo: enveil-dev-off"
