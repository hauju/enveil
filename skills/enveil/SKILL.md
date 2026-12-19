---
name: enveil
description: Use the enveil CLI to give commands the secrets they need without the values ever reaching the transcript. Use when a project has an `.enveil.toml`, when a command needs environment variables, API keys or a DATABASE_URL, when asked to add, rotate, roll back or move secrets, or to migrate a repo's `.env` files into enveil. Triggers include "enveil", "secrets", ".env", "env vars", "API key", "rotate the key", "run with secrets", "import .env".
---

# enveil

enveil stores a project's secrets per environment (`dev`, `staging`, `prod`),
encrypted, versioned, and with every read recorded against whoever asked.
Your job with it: **let commands use secrets without you seeing them.**

A value you print lands in the transcript, in logs and possibly in a model
provider's history. Treat every command that prints a value as a disclosure.

## Rules

1. **Run, don't read.** Use `enveil run -- <cmd>`. Never `cat .env`,
   `enveil get`, `enveil pull`, or `env`/`printenv` inside `enveil run`,
   unless the user explicitly asks to see a value.
2. **Names are free, values are not.** `list` and `history` fetch no values.
   Use them to check what exists.
3. **Undo without looking.** A bad rotation is fixed with `history` + `rollback`,
   never by fetching the old value and setting it again.
4. **Never pass a value as an argument.** `enveil set KEY value` leaves it in
   shell history and the process list. Pipe it or let the user type it.
5. **Never write a secret into a tracked file**: no `.env` commits, no values in
   code, config, docs, or commit messages.
6. **Reads are budgeted and audited.** Don't loop over `get`. A refusal for
   going over the budget is intended behavior, not something to retry around.

## Setup

`.enveil.toml` (committed, holds no secrets) names the server, project and
default environment. It is found in the current directory or any parent.

```sh
enveil init --project my-app --environment dev --server https://enveil.oxidt.com
enveil init --project my-app --create --server https://enveil.oxidt.com  # project doesn't exist yet
enveil init --project my-app --agents   # also add enveil rules to AGENTS.md and CLAUDE.md
enveil login        # browser sign-in, token in the OS keychain. Renews itself while the CLI is used; only 90 unused days need a new login. The user must do this.
```

For `init`, `--server` defaults to `$ENVEIL_SERVER`, else `http://localhost:8080`,
so pass it for a real deployment unless `ENVEIL_SERVER` is set. Every other
command needs `--server`, an applicable `.enveil.toml` or `$ENVEIL_SERVER` and
fails without one. `login`, `logout` and `projects` work outside a project: they use `--server`, then the
enclosing `.enveil.toml`, then `$ENVEIL_SERVER`.

Without a `.enveil.toml`, name the project with `-p <project>` and the server
with `--server <url>` (or `$ENVEIL_SERVER`); the environment defaults to
`dev`. Either flag also overrides the file when there is one. A file fills in
what the flags left out only for its own project: with `-p` naming another
project it is ignored entirely, so pass `--server` (or set `$ENVEIL_SERVER`)
and `-e` if the environment is not `dev`.

`ENVEIL_TOKEN` is sent only to a server named by `--server` or by a matching
`$ENVEIL_SERVER`, never to one that only `.enveil.toml` names. If a command
stops with `ENVEIL_TOKEN was not sent to …`, show the user the URL and ask
whether they trust it. Don't set it yourself.

Credential order: `ENVEIL_TOKEN` (a machine identity, `evl_…`) → keychain →
GitHub Actions OIDC. `login` opens a browser, so if you have no credential,
ask the user to run `! enveil login` rather than attempting it yourself. On a
machine without a local browser (SSH, a VPS, a cloud sandbox),
`! enveil login --device` is the headless form: it prints a code the user
approves in any browser.

## Everyday commands

All take `-e <env>`, `-p <project>` and `--server <url>` to override the
`.enveil.toml` values.

```sh
enveil list                         # key names and expiry dates, no values
enveil run -- cargo test            # secrets in the child's env; nothing on disk
enveil run --only DATABASE_URL -- cargo test          # pass only the keys needed
enveil run --for 10m -- ./deploy.sh                   # stop command & subprocesses after 10m
enveil run -e staging -- ./deploy.sh
enveil history DATABASE_URL         # versions, no values
enveil rollback DATABASE_URL 3      # restore version 3 without printing it
enveil deleted                      # recently deleted secrets (kept 30 days), no values
enveil undelete DATABASE_URL        # restore a deleted secret without printing it
enveil projects                     # projects this credential can reach
enveil environments                 # environments of the configured project
enveil whoami                       # who this credential is: scopes, expiry, read limits
```

`run` removes `ENVEIL_TOKEN` from the child's environment, so the command
cannot use the token to fetch more. If `ENVEIL_TOKEN` is a proxy-only
identity, plain `run` switches to `--proxy` by itself and says so on stderr.

`whoami` needs no `.enveil.toml`. Run it first when unsure what you may do.

A key `list` shows as `linked to shared/prod:KEY` reads its value from that
project. Change it there, not here: `set` on a linked key is refused. Linking
(`enveil link KEY --from shared`) needs an admin's own login.

`--json` prints one JSON document for `list`, `history`, `projects`,
`environments`, `hosts KEY` and `whoami`; other commands ignore it. It never
contains a value. Parse it instead of the text output.

### Setting a value

```sh
printf %s "$NEW_VALUE" | enveil set STRIPE_SECRET_KEY   # from stdin
enveil set STRIPE_SECRET_KEY                            # hidden prompt, for the user
enveil set STRIPE_SECRET_KEY --expires 90d              # or RFC 3339, 12w, 1y; --no-expiry clears
```

An expiry belongs to the key in every environment, so `--expires` and
`--no-expiry` need write access to the whole project. A token scoped to one
environment is refused, and the value is not written either.

If you don't have the value, ask the user to run
`! enveil set KEY` so they type it at the hidden prompt. Don't ask them to
paste it into the chat.

### Using a secret without seeing it (`--proxy`)

`enveil run` exposes real values to the child, so anything you can run can also
print them. For a secret that is only ever sent to known HTTPS APIs, restrict it
to those hosts and run through the proxy:

```sh
enveil capabilities --json                      # works with proxy-only access
enveil hosts STRIPE_SECRET_KEY 'GET api.stripe.com/v1/balance'  # replace with one exact rule
enveil hosts STRIPE_SECRET_KEY                  # show them
enveil hosts STRIPE_SECRET_KEY --clear          # stop proxying
enveil hosts STRIPE_SECRET_KEY --approval on    # a person approves each agent first
enveil set KEY --hosts a.com,b.com              # set value and hosts together
enveil run --proxy -- bun run dev
```

With `--proxy` the child sees `__enveil_KEY_…__` instead of the value, and the
server injects it only on allowed HTTPS requests and in allowed slots. A bare
host permits all routes. An exact rule requires the listed method and path,
without a query string, so put the key in a header there. New keys
default to `auth` (credential headers including Basic). Check `proxy_slots` with
`enveil hosts KEY --json`. Older keys may allow any header, path and query.
Use literal placeholders in headers and Basic credentials. Percent-encoded
ones are checked but never replaced there. Hop-by-hop headers, including
`Proxy-Authorization` and fields named by `Connection`, always forbid placeholders.
**Request bodies are never substituted**, so an API that wants the key in a JSON body won't work this way. Secrets without
hosts are left out entirely; the command has to get them some other way.

Enveil marks proxy refusals with `x-enveil-error`. On `403 proxy_host_not_allowed`,
report the key and host to the user and stop. Do not retry, change hosts,
bypass the proxy or fetch raw credentials. A person can check HTTPS, port 443
and `enveil hosts KEY`. Supplying hosts replaces the entire list.

A 403 with reason `proxy_slot_denied` means a placeholder was in a forbidden
slot. Report the key and slot to the user and stop. Any suggested `--inject`
command is for a person to review. Never widen slots, bypass the proxy or
fall back to raw credentials to work around a refusal.

A combined `enveil hosts` change to hosts, slots or approval succeeds or fails
as a unit. If the server needs an upgrade, report that and stop. Never split the change.

Hosts are stored on the server and apply to every environment. Changing them
needs project write access, which is deliberate: don't try to widen them to
make something work. Report back instead.

A secret marked `(approval)` in `enveil list` needs a person's go-ahead before
the proxy injects it for your identity. The first request is refused with a 403
whose body reads `Approval needed to use KEY at HOST: <url>`. Pass that line to
the user, wait until they say it is approved, then retry. Don't switch approval
off yourself.

Prefer `--proxy` whenever the project has proxied secrets. The startup lines it
prints are safe to show. The CLI also reports host refusals once per key and
host. The server audits the method, host, path with placeholders reduced to
`{KEY}` and no query, and the upstream status when recorded.

`hosts` and `run --proxy` need a server that stores per-secret hosts. If proxy mode is unavailable, stop and report it. Keep the credential out of the child process.

## Getting an identity for an agent

An agent or CI job should run on its own machine identity, scoped to what it
needs, not on a person's login:

```sh
ENVEIL_TOKEN=$(enveil identity create --name ci-deploy --scope my-app:prod \
  --capability proxy --expires 30d)    # optional: --budget 60/600 (reads per minute/hour)
enveil identity revoke <id>
```

Only the token goes to stdout; the id, scopes and expiry go to stderr. Repeat
`--scope` for more; `--scope my-app` covers every environment. Prefer
`--capability proxy` and set the API keys' hosts with `enveil hosts`, so the
agent uses the keys without being able to read them. Like `projects`, it works
outside a project.

A machine token (`ENVEIL_TOKEN`, `evl_…`) is refused with a 403, so an agent
cannot mint itself more access. Ask the user to run
`! enveil identity create …` with their own login.

## MCP servers

Wrap the MCP server process, not `claude`, so the agent's shell never sees
the keys. Prefer `--proxy` with `enveil hosts`, since an MCP server talks to
one API host:

```json
"dataforseo": {
  "command": "enveil",
  "args": ["run", "-p", "accounts", "--proxy", "--", "bunx", "dataforseo-mcp"],
  "env": {"ENVEIL_SERVER": "https://enveil.oxidt.com"}
}
```

## Moving a repo onto enveil

```sh
enveil init --project <repo-name> --create --server <url>
enveil import --dry-run      # .env → default env, .env.<name> → <name>; shows keys, not values
enveil import
```

`production` maps to `prod`, `development` to `dev` and `stage` to `staging`.
Example and template files are skipped, as are files with no matching
environment. After a successful import, suggest deleting the local `.env`
files and switching scripts to `enveil run --`. Don't delete them yourself.

`push --dry-run` does the same for a single file (`--file`, default `.env`).

## Documenting the variables

```sh
enveil example               # .env.example: one KEY= line per key, sorted, no values
enveil example --all         # keys from every environment this credential can read
enveil example --force       # overwrite an existing file
enveil example --check       # exit 1 if a stored key is missing from the file; extra keys only warn
```

Fetches key names only, so it discloses nothing and costs no read budget. The
file is meant to be committed. Regenerate it instead of hand-editing when keys
change.

## When a file is unavoidable

Some tools only read a real `.env`:

```sh
enveil pull                  # writes .env with mode 0600; refuses to overwrite
enveil pull --out .env.local --force
```

It warns if the file isn't gitignored. Fix the `.gitignore` before doing
anything else. Prefer `run` whenever the tool accepts environment variables.

## Errors

Branch on the exit code, not the message. `run` exits with the command's own
status, so these codes mean enveil failed only when `run` never started it.

| Exit | Message | Meaning |
| --- | --- | --- |
| 1 | `No .enveil.toml found` | Run `enveil init` in the repo root, or pass `-p <project>` |
| 1 | `ENVEIL_TOKEN was not sent to …` | Only `.enveil.toml` names that server. Ask the user whether they trust it |
| 2 | `No credential` | User must `enveil login`, or set `ENVEIL_TOKEN` |
| 2 | `Session expired` | The server refused the login: it went 90 days unused or was revoked. User must `enveil login` |
| 1 | `Could not renew the session right now` | Rate limit or server trouble while renewing; the login is kept. Try again later, don't loop |
| 5 | Project or secret "not found" | Also what you get for a project the credential has no scope for. Check `enveil projects` before assuming it's missing |
| 4 | 429 / read budget exceeded | Reading too fast. Stop and tell the user; don't retry in a loop |
| 3 | 401 / 403 | The credential lacks the scope for that environment. Check `enveil whoami` |
| 3 | `… is protected` | A member's login can't read or change values in a protected environment (production by default). Ask an admin, or use a machine identity scoped to it. Don't work around it |
| 124 | `time is up (…)` | `enveil run --for` reached its time limit and stopped the command and its process group |
| 127 | `no such executable` | The command passed to `enveil run` was not found |
| 1 | anything else | Read the message |

## Agents over MCP

The server exposes the same store at `/mcp` for a machine identity token. The
tools are `whoami`, `list_projects`, `list_environments`, `list_secrets`,
`list_deleted_secrets`, `get_secret`, `set_secret`, `export_environment`,
`secret_history`, `rollback_secret`, `undelete_secret`, `link_secret`, `trust_policy_list` and `trust_policy_create`.
The last three require a person’s credential. Creating a link or policy requires an admin.
The same rules apply: `list_secrets`, `list_deleted_secrets`, `secret_history`,
`rollback_secret` and `undelete_secret` disclose nothing,
while `get_secret` and `export_environment` disclose values and are recorded.
