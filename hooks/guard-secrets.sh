#!/bin/sh
# PreToolUse hook for Bash: inside a project with an .enveil.toml, refuse
# commands that would print secret values into the transcript, or switch off
# the approval a person gives before the proxy injects a secret. Exit 2 blocks
# the call and shows Claude the reason; everything else passes untouched.

input=$(cat)
if command -v jq >/dev/null 2>&1; then
  cmd=$(printf '%s' "$input" | jq -r '.tool_input.command // empty')
  dir=$(printf '%s' "$input" | jq -r '.cwd // empty')
else
  # No jq: match against the raw JSON, which can only over-match.
  cmd=$(printf '%s' "$input" | sed 's/\\n/;/g; s/\\"/"/g')
  dir=
fi
[ -n "$dir" ] || dir=$PWD

# Only where enveil is in use.
while [ ! -f "$dir/.enveil.toml" ]; do
  case $dir in /|.|'') exit 0 ;; esac
  dir=$(dirname "$dir")
done

S='[[:space:]]'
E="(^|[^[:alnum:]_.-])enveil($S+-[^[:space:]]+($S+[^-[:space:]][^[:space:]]*)?)*$S+"
END='($|[[:space:]|;&>)"])'
# `env` alone prints everything; `env A=1 cmd` only sets variables.
ENV_ALONE='env[[:space:]]*($|[|;&>)"])'

block() {
  echo "enveil: $1" >&2
  exit 2
}

matches() {
  printf '%s\n' "$cmd" | grep -Eq "$1"
}

matches "${E}get$END" &&
  block "'enveil get' prints a secret into the transcript; use 'enveil run -- <cmd>' so the command gets it unseen."
matches "${E}pull$END" &&
  block "'enveil pull' writes secrets to disk; use 'enveil run -- <cmd>' instead."
matches "${E}run$S[^;&|]*--$S+(printenv$END|$ENV_ALONE)" &&
  block "printing the environment inside 'enveil run' discloses every secret; use 'enveil list' for key names."
matches "${E}hosts$S[^;&|]*--approval(=|$S+)(off|false|no|0)$END" &&
  block "switching off proxy approval is the user's decision; ask them to run it."

# Templates hold no values; drop them before looking for .env reads.
cmd=$(printf '%s\n' "$cmd" | sed -E 's/\.env\.(example|sample|template|dist)//g')
matches "(^|[^[:alnum:]_.-])(cat|less|more|head|tail|bat)$S([^;&|]*[[:space:]/'\"])?\.env(\.[[:alnum:]_-]+)?($|[[:space:]'\";&|>)])" &&
  block "reading a .env file discloses its secrets; use 'enveil list' for key names or 'enveil run -- <cmd>' to use them."

exit 0
