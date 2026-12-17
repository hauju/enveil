# Sandbox for the debug CLI: `source scripts/dev-env.fish`
#
# Points this shell at a throwaway XDG_CONFIG_HOME (so proxy-ca and login.lock
# stay isolated), targets a local enveil server on 127.0.0.1:8080, clears
# ENVEIL_TOKEN, and adds `enveil-dev` (debug build). Undo with `enveil-dev-off`.

set -l root (path resolve (status dirname)/..)
set -l tmpdir (set -q TMPDIR; and echo (string trim --right --chars=/ -- $TMPDIR); or echo /tmp)
set -l sandbox (mktemp -d "$tmpdir/enveil-dev.XXXXXX")
if test $status -ne 0 -o -z "$sandbox"
    echo "enveil-dev: failed to create sandbox directory" >&2
    return 1
end

set -g __enveil_saved
for v in XDG_CONFIG_HOME ENVEIL_SERVER ENVEIL_TOKEN ENVEIL_ORG
    if set -q $v
        set -g __enveil_saved_$v $$v
        set -a __enveil_saved $v
    end
end

set -g __enveil_sandbox $sandbox
set -gx XDG_CONFIG_HOME "$__enveil_sandbox/config"
mkdir -p "$XDG_CONFIG_HOME"
set -gx ENVEIL_SERVER "http://127.0.0.1:8080"
set -e ENVEIL_TOKEN ENVEIL_ORG

function enveil-dev --inherit-variable root --description 'debug enveil CLI against the local sandbox'
    # Explicit --server ensures an enclosing repo's .enveil.toml cannot point
    # enveil-dev at production.
    cargo run -q --manifest-path $root/Cargo.toml -p enveil-cli -- --server $ENVEIL_SERVER $argv
end

function enveil-dev-off --description 'leave the enveil dev sandbox'
    echo "removing sandbox $__enveil_sandbox"
    rm -rf $__enveil_sandbox
    set -e XDG_CONFIG_HOME ENVEIL_SERVER ENVEIL_TOKEN ENVEIL_ORG __enveil_sandbox
    for v in $__enveil_saved
        set -l saved __enveil_saved_$v
        set -gx $v $$saved
        set -e $saved
    end
    set -e __enveil_saved
    functions -e enveil-dev enveil-dev-off
end

echo "enveil sandbox:"
echo "  XDG_CONFIG_HOME=$XDG_CONFIG_HOME   (isolated proxy-ca and login.lock)"
echo "  ENVEIL_SERVER=$ENVEIL_SERVER"
echo "  enveil-dev whoami, enveil-dev list, enveil-dev run --proxy -- <cmd>"
echo "  undo: enveil-dev-off"
