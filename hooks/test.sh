#!/bin/sh
# Feeds sample PreToolUse inputs through guard-secrets.sh, inside and outside
# an enveil project, with and without jq on the PATH. Run: sh hooks/test.sh
guard="$(cd "$(dirname "$0")" && pwd)/guard-secrets.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/project/sub" "$tmp/plain" "$tmp/nojq"
touch "$tmp/project/.enveil.toml"
# A PATH with the tools the guard needs but no jq.
for tool in sh cat sed grep dirname; do ln -s "$(command -v $tool)" "$tmp/nojq/$tool"; done
failed=0

# expect <exit code> <dir> <command>
expect() {
  json=$(printf '{"tool_name":"Bash","cwd":"%s","tool_input":{"command":"%s"}}' "$2" "$3")
  for path in "$PATH" "$tmp/nojq"; do
    got=$(cd "$2" && printf '%s' "$json" | PATH=$path sh "$guard" 2>/dev/null; echo $?)
    label=jq; [ "$path" = "$PATH" ] || label=nojq
    if [ "$got" = "$1" ]; then
      echo "ok   $1 $label ${2#"$tmp"/}: $3"
    else
      echo "FAIL $label ${2#"$tmp"/}: $3 (want $1, got $got)"
      failed=1
    fi
  done
}

p="$tmp/project/sub"
expect 2 "$p" 'enveil get DATABASE_URL'
expect 2 "$p" 'enveil -p acme get STRIPE_KEY'
expect 2 "$p" 'enveil pull --force'
expect 2 "$p" 'enveil run -- printenv'
expect 2 "$p" 'enveil run -e prod -- env | grep KEY'
expect 2 "$p" 'enveil hosts STRIPE_KEY --approval off'
expect 2 "$p" 'enveil -p acme hosts STRIPE_KEY --approval=false'
expect 0 "$p" 'enveil hosts STRIPE_KEY --approval on'
expect 2 "$p" 'cat .env'
expect 2 "$p" 'tail -n 5 ../.env.production'
expect 0 "$p" 'cat .env.example'
expect 0 "$p" 'enveil run -- env RUST_LOG=debug cargo test'
expect 0 "$p" 'enveil list && enveil history DATABASE_URL'
expect 0 "$p" 'ls -la .env'
expect 0 "$tmp/plain" 'enveil get DATABASE_URL'
expect 0 "$tmp/plain" 'cat .env'

exit $failed
