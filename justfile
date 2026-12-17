# Run these from the generated project root.
init:
    cd app && docker compose up -d

assets:
    cd app && bun install --frozen-lockfile
    cd app && bun run styles

serve:
    cd app && dx serve --addr 127.0.0.1

check:
    bash scripts/check.sh

safelist:
    cd app && just safelist

ferriskey:
    cd app && just ferriskey
