# enveil

Secret management for projects that are worked on by agents as well as people.

A project holds environments (`dev`, `staging`, `prod`); each environment holds
versioned secret values. Values are encrypted at rest under a per-project data
key, every disclosure is recorded against the identity that asked, and an agent
gets a credential scoped to exactly the environments it needs rather than a copy
of its author's access.

## Why it is shaped this way

**An agent is not a user.** A personal API key inherits everything its owner can
reach — in a secret manager, every project in the organization. That is more
authority than something running unattended should hold. enveil issues *machine
identities* instead: a token with an explicit scope list, its own expiry, and
revocation that does not disturb the person who created it.

**A scope is not a limit.** An identity scoped to one environment can still
read every secret in it, in a loop, in seconds. Each identity therefore carries
a read budget — secrets disclosed per minute and per hour — charged per secret,
so an export costs what it discloses rather than one unit. Going over is
refused and recorded. Be clear about what this buys: it bounds repeated mass
reads and slow enumeration and makes a runaway agent visible; it does not
prevent one authorised export of what is already in scope.

**Undoing a bad rotation should not require seeing the secret.** Writes append:
a new value archives the one it replaced rather than overwriting it. `rollback`
copies an archived value forward without decrypting it, so recovery never puts
a credential in front of a person — or an agent — who only needed the outage to
stop.

**The read is the interesting event.** A write is something someone did
deliberately; a read is how a credential actually leaves the system. Every read
is recorded — who, what, when, from where — and the audit write lives inside the
same function that decrypts, so a new endpoint cannot return a secret without
recording it.

**Secrets should not need to touch disk.** `enveil run -- your-command` puts the
environment into a child process and writes nothing. `enveil pull` exists for
tooling that insists on a real `.env`, and warns when the file it just wrote is
not gitignored.

## Using it

```sh
enveil init --project acme-api --environment dev --server https://enveil.example
enveil login                         # browser sign-in; token goes to the OS keychain

enveil list                          # key names; no values fetched
enveil get DATABASE_URL              # one value, recorded in the trail
enveil run -- cargo test             # secrets in the child's environment only
enveil run --proxy -- npm run dev    # proxied secrets as placeholders (below)
enveil history DATABASE_URL          # every value it has held, no values fetched
enveil rollback DATABASE_URL 3       # undo a bad rotation without seeing it
enveil pull                          # write .env (0600) when you must
enveil push --dry-run                # show what would change, never the values
enveil example                       # write .env.example: key names, no values
enveil example --check               # exit 1 if .env.example lacks a stored key
```

To move a project's existing `.env` files in — `.env` to the default
environment, `.env.<name>` to the environment of that name (`production` →
`prod`), templates skipped:

```sh
enveil init --project my-app --create   # creates the project if it is missing
enveil import --dry-run                  # then without --dry-run

# every project under ~/projects at once
for d in ~/projects/*/; do (cd "$d" && [ -f .env ] && \
  enveil init --project "$(basename "$d")" --create && enveil import); done
```

Set `ENVEIL_SERVER` once (`set -Ux ENVEIL_SERVER https://enveil.example` in
fish) and `init`, `login`, `logout` and `projects` use it from any directory.
A project's `.enveil.toml` still wins inside that project.

`ENVEIL_TOKEN` takes precedence over the keychain, so an agent or script given
a machine identity (`evl_…`, from the dashboard) acts as that identity rather
than as the person who logged in.

Agents reach the same store over MCP. Point an MCP client at `/mcp` with a
machine identity token; the tools are `list_projects`, `list_environments`,
`list_secrets`, `get_secret`, `set_secret`, `export_environment`,
`secret_history` and `rollback_secret`. Tool
descriptions say which calls disclose credentials and that they are attributed,
so a model can prefer the ones that do not. A project the identity holds no
scope for is reported as absent rather than forbidden, so an agent cannot map
the organization by guessing slugs.

### Using a secret without seeing it

`enveil run` puts real values in the child's environment, so an agent that can
run commands can also run `env`. For a secret that is only ever sent to known
APIs, give it allowed hosts:

```sh
enveil hosts STRIPE_SECRET_KEY api.stripe.com   # or: enveil set KEY --hosts a,b
enveil hosts STRIPE_SECRET_KEY                  # show them; --clear removes them
enveil run --proxy -- npm run dev
```

With `--proxy`, a secret that has allowed hosts reaches the command as a random
placeholder (`__enveil_STRIPE_SECRET_KEY_…__`). `enveil` stays running as a
local HTTPS proxy, points the child at it (`HTTPS_PROXY` and friends) and at a
CA bundle that trusts it (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`,
`REQUESTS_CA_BUNDLE`, …), and swaps the placeholder for the value only on
requests to those hosts. Secrets without hosts are passed as they are — the
application still needs its `DATABASE_URL`. Every substitution is printed as
key, method, host and path; a placeholder sent anywhere else goes out unchanged
and is reported.

The hosts are stored on the server, per secret, and changing them needs write
access to the whole project. An agent editing the repository cannot add a host
of its own.

What is substituted: request headers, the path and the query string
(percent-encoded), and `Authorization: Basic`, which is decoded, substituted and
re-encoded because SDKs encode `user:pass` before the request is sent. Request
bodies are never touched, and plain `http://` requests are forwarded without
substitution. The proxy refuses private, loopback and link-local upstreams, so
it is not a way to the metadata service. Its CA is generated once per machine
in `~/.config/enveil/proxy-ca` (or `$XDG_CONFIG_HOME/enveil/proxy-ca`) and only
its owner can read the key.

The limit is plain: the values are in `enveil`'s memory on the same machine as
the agent. This stops an agent from printing a credential; it does not stop a
process with the rights to read another process's memory. Running the proxy on
the server, so the values never reach the agent's machine, is the next step.

### CI without a stored token

An `evl_` token sitting in GitHub Actions secrets is a long-lived credential in
someone else's database — the arrangement enveil exists to replace. Register a
trust policy instead, and the workflow proves who it is with the OIDC token
GitHub mints per run:

```yaml
permissions:
  id-token: write        # the only credential this job needs
env:
  ENVEIL_ORG: acme       # whose trust policies apply; or `org` in .enveil.toml
steps:
  - run: enveil run -- ./deploy.sh
```

`enveil` notices it is running in Actions, mints an OIDC token, exchanges it for
an identity that expires in minutes, and uses that. Nothing durable is stored on
the CI side.

The exchange names its organization, and only that organization's policies are
matched — another tenant registering a policy for your workflow can neither
receive its credentials nor block them.

A policy names one issuer, one subject pattern and one audience. Subjects may
end in `:*` to cover every branch of a repository; an unanchored `repo:acme/api*`
is refused, because it would also match `repo:acme/api-staging` — a different
repository with different writers. Deleting a policy revokes every identity it
issued, so withdrawing trust is immediate rather than "immediate in fifteen
minutes".

CI and scripts can also use the same surface over plain HTTP:

```sh
curl -H "Authorization: Bearer $ENVEIL_TOKEN" \
  https://enveil.example/api/v1/projects/acme-api/environments/prod/export > .env
```

## Layout

| Path | What it is |
| --- | --- |
| `app/` | Dioxus 0.7 fullstack app: dashboard, MCP server, token API, auth |
| `crates/enveil-core/` | Domain types and rules — scopes, capabilities, audit actions. No database, no HTTP |
| `crates/enveil-cli/` | The `enveil` binary |
| `crates/enveil-proxy/` | The credential-injecting HTTPS proxy behind `enveil run --proxy`. No enveil client or server types |

Auth, crypto and SMTP come from [oxidt-kit](https://github.com/oxidt/oxidt-kit) by
pinned tag, so a fix lands once rather than once per app.

## Running it locally

Needs Rust (pinned toolchain), Dioxus CLI 0.7.10, Bun, Docker and `just`.

```sh
just init                            # PostgreSQL + Mailpit
just encryption-key                  # put the result in app/.env as ENCRYPTION_KEY
just assets
just serve                           # http://localhost:8080
```

`ENCRYPTION_KEY` is required — it wraps every project data key, and the app
refuses to start without one rather than silently storing plaintext. **Back it
up somewhere that is not this database**: losing it makes every stored secret
unrecoverable. Rotating it re-wraps one column per project; the values
themselves are never re-encrypted:

```sh
# stop the app first; it holds the old key
NEW_ENCRYPTION_KEY=$(openssl rand -base64 32) enveil-server rotate-master-key
# then set ENCRYPTION_KEY to the new key and start the app
```

Stored values are bound to their project, environment and key name, and each
project key to its project and master key (AES-GCM associated data). Copying
ciphertext between rows — `prod` into `dev`, one project's key into another —
makes it fail to decrypt rather than disclose it somewhere else.

For a project, secrets and an agent token to try the CLI against:

```sh
cargo run -p enveil --features server -- seed-demo
```

That command is compiled out of release builds.

## Checks

```sh
just check                           # fmt, clippy, wasm, tests
cargo test -p enveil-core            # domain rules, no database needed
```

Tests need `DATABASE_URL` pointing at a PostgreSQL role that may create
databases; `#[sqlx::test]` gives each case its own.
