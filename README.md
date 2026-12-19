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
prevent one authorised export of what is already in scope. When a budget trips,
the organization's owners and admins are emailed, at most once a day per identity.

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

### Install

```sh
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/hauju/enveil/releases/latest/download/enveil-cli-installer.sh | sh
cargo install --path crates/enveil-cli   # from a checkout instead
enveil completions fish > ~/.config/fish/completions/enveil.fish
```

```sh
enveil setup --server https://enveil.example  # guided login, project selection and optional import
enveil doctor                                # verify the target, identity and visible key counts
enveil diff dev prod                         # compare key names only, - dev only, + prod only
```

Setup asks before comparing each local file with stored values and again before
applying changes. It leaves an existing project configuration in place.
`doctor` and `diff` also accept `--json`. A proxy-only identity can use `doctor`
to check its proxy keys. Comparing environments requires read access to both.

### Manual setup and everyday use

```sh
enveil init --project acme-api --environment dev --server https://enveil.example
enveil login                         # browser sign-in; token goes to the OS keychain,
                                     # renews itself while used, 90 unused days end it
enveil login --device                # no local browser (SSH, VPS, cloud agent): approve a code

enveil list                          # key names; no values fetched
enveil get DATABASE_URL              # one value, recorded in the trail
enveil set STRIPE_KEY --expires 90d  # owners and admins are emailed a week before it lapses
enveil run -- cargo test             # secrets in the child's environment only
enveil run --proxy -- bun run dev    # proxied secrets as placeholders (below)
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

Every command takes `-p/--project` and `--server` to override the file, and
with `-p` none is needed: `enveil run -p accounts -- bunx some-mcp` works from
any directory, which suits an MCP server launched from an unrelated repo.
A file there fills in what the command line left out only when it names the
same project; a file for another project is ignored, so the environment
defaults to `dev` and the server comes from `--server` or `ENVEIL_SERVER`.

`ENVEIL_TOKEN` takes precedence over the keychain, so an agent or script given
a machine identity (`evl_…`, from the dashboard) acts as that identity rather
than as the person who logged in.
It is sent only to a server you named with `--server` or `ENVEIL_SERVER`, not to
one that only a repository's `.enveil.toml` names.

A person can mint one from the CLI too. Only the token goes to stdout, and a
machine identity asking is refused:

```sh
ENVEIL_TOKEN=$(enveil identity create --name ci --scope my-app:prod --capability proxy --expires 30d)
enveil identity revoke <id>
```

Agents reach the same store over MCP. Point an MCP client at `/mcp` with a
machine identity token; the tools are `whoami`, `list_projects`,
`list_environments`, `list_secrets`, `get_secret`, `set_secret`,
`export_environment`, `secret_history`, `rollback_secret`, `link_secret`,
`trust_policy_list` and `trust_policy_create`; the last three take a person's
credential, and creating a link or a policy needs an admin or owner. Tool
descriptions say which calls disclose credentials and that they are attributed,
so a model can prefer the ones that do not. A project the identity holds no
scope for is reported as absent rather than forbidden, so an agent cannot map
the organization by guessing slugs.

Budget refusals and conflicts are MCP tool errors (`isError: true`), with
`reason` and `retryable` fields in the structured result and its text content.
The token API returns the same fields alongside its existing `error` message.
For `read_budget_exceeded` or `rate_limit_exceeded`, wait for the budget window
to reset; do not retry in a loop. A `conflict` needs changed input.

### For agents

The CLI carries an agent skill that teaches running with secrets rather than
reading them. It is built into the binary, so what it describes matches the
version installed:

```sh
enveil skill install --claude    # .claude/skills/enveil; --global for ~/.claude
enveil skill install --codex     # .agents/skills/enveil; --global for ~/.agents
enveil skill install --hermes    # ~/.hermes/skills/enveil
enveil skill show                # print it instead
```

For Claude Code, the plugin brings the same skill plus a guard:

```sh
claude plugin marketplace add hauju/enveil
claude plugin install enveil@enveil
```

Inside a project with an `.enveil.toml`, its hook refuses `enveil get`,
`enveil pull`, `env` or `printenv` under `enveil run`, and `cat`-style reads of
`.env` files, and names the command to use instead.

### Using a secret without seeing it

`enveil run` puts real values in the child's environment, so an agent that can
run commands can also run `env`. For a secret that is only ever sent to known
APIs, give it allowed hosts:

```sh
enveil hosts STRIPE_SECRET_KEY 'GET api.stripe.com/v1/balance'
enveil capabilities --json                      # proxy rules and approval requirements
enveil hosts STRIPE_SECRET_KEY                  # show them; --clear removes them
enveil hosts STRIPE_SECRET_KEY --inject auth    # restrict injection to credential headers
enveil hosts STRIPE_SECRET_KEY --approval on    # a person approves each agent first
enveil run --proxy -- bun run dev
```

A bare host allows all routes at that host. Pass one quoted `METHOD host/path`
per allowed route to narrow access. Each update replaces the full list across
the project. Exact routes match the method and case-sensitive path together.
They accept no query string, URL escapes, wildcards or path placeholders.
Use headers for credentials on these routes. The server checks every key used
before seeking approval or decrypting a value.

`enveil capabilities` works with a proxy-only identity. It shows the configured
keys, allowed rules and whether machine approval is required in this environment.
It makes no provider request. Keep credentials and sensitive identifiers out
of route names because agents can see this metadata.

With `--proxy`, the CLI fetches **metadata only** and gives the command random
placeholders (`__enveil_STRIPE_SECRET_KEY_…__`). A local HTTPS adapter forwards
requests over authenticated HTTPS to enveil. The server checks the identity and
allowed hosts on every request, injects the values, and connects to the upstream.
No secret values are downloaded by the CLI. Revocation, expiry, rotation and
removed hosts apply to subsequent requests without restarting the command. The
adapter reads the allowed hosts at startup, so a newly added host is relayed
only after the command restarts.

Give agents a machine identity with **Proxy only** access to the required
environment. This grants use through the proxy, but denies reads, exports,
history and writes. Read/write tokens still work, but retain their ability to
fetch plaintext. Proxy usage is metered and audited separately as `secret_proxied`.
The audit trail shows method, host, path (placeholders reduced to `{KEY}`, no
query) and upstream status when recorded.

With `--approval on`, an identity's first use of the key at a host is refused
with a 403 naming the web app's Approvals page, where a person approves it for
1 hour, 1 day, 30 days or until revoked. The agent retries afterwards and still
receives only a placeholder from enveil.

Only secrets with allowed hosts are supplied in proxy mode. Other values, such as
`DATABASE_URL`, must come from your application's development configuration.
There is no plaintext fallback, including when connecting to an older server.
The server URL must use HTTPS; loopback HTTP is allowed for local development.

The adapter sets `HTTPS_PROXY` and related variables plus a CA bundle
(`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, …). Its CA lives in
`~/.config/enveil/proxy-ca` (or `$XDG_CONFIG_HOME/enveil/proxy-ca`). Only its owner
can read the key. The server needs no publicly exposed forward-proxy port:
traffic uses the existing authenticated API through your HTTPS ingress.

Allowed hosts are stored on the server, per secret. Changing them needs write
access to the whole project. Remote requests are limited to these hosts over
HTTPS on port 443. Private, loopback and link-local upstream addresses are
refused, DNS answers are pinned to the connection, and redirects are returned
to the client for a fresh policy check. Responses stream back, including SSE.

New secrets allow injection only in `auth` headers (`authorization`, including
Basic, `x-api-key`, `api-key`, `x-goog-api-key`, `x-auth-token` and `private-token`).
A person can replace the list with `enveil hosts KEY --inject auth,query`.
Other slots are `header:NAME`, `header:*` and `path`. Keys already proxied at
upgrade keep `header:*,path,query`. Review them with `enveil hosts KEY` and
narrow them where possible. Links use the source's slots. A forbidden placement
refuses the whole request with `403 proxy_slot_denied` before approval or use.
That includes hop-by-hop headers and fields named by `Connection`. Encoded
placeholders in headers or Basic credentials are checked but stay unchanged.
Use literal placeholders there for injection.

`enveil hosts KEY api.example.com --inject auth --approval on` saves all three
settings together. On older servers a combined change fails without writing.
Single-field commands still work.

The adapter refuses this run's placeholders on plain HTTP, ports other than 443
and unlisted hosts. Other traffic to those destinations passes through. The
server also refuses the whole request if any key is unavailable at the host.
On `403 proxy_host_not_allowed`, report the key and host and stop. A person
can check `enveil hosts KEY` before replacing the entire list. The CLI warns
once per key and host. Enveil marks its own refusals with `x-enveil-error`
and strips that header from upstream responses.

Request bodies are unchanged. The adapter terminates TLS for every HTTPS host
it handles. Clients must honour the proxy and CA settings. Certificate pinning,
WebSocket upgrades and non-HTTP protocols are unsupported.

Trust the allowed upstreams: the proxy controls where it sends credentials, but
cannot prevent an upstream from reflecting a value in a response or storing it.
Route rules do not inspect request bodies or filter responses. A single endpoint
such as GraphQL can still execute many operations. Limit the provider token too.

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
the CI side. `enveil init` does not write `org`; add it to `.enveil.toml` by
hand or set `ENVEIL_ORG`.

The exchange names its organization, and only that organization's policies are
matched — another tenant registering a policy for your workflow can neither
receive its credentials nor block them.

A policy names one issuer, one subject pattern, one audience, and what the
identities it mints may reach: a whole project, or one environment of it.
Subjects may end in `:*` to cover every branch of a repository; an unanchored
`repo:acme/api*` is refused, because it would also match
`repo:acme/api-staging` — a different repository with different writers. So is
a wildcard straight after the kind of subject (`repo:*`, `project_path:*`,
`organization:*`, `system:serviceaccount:*`): it names no owner, so it would
admit every repository on the provider or every namespace in the cluster. A
policy stored before that rule matches nothing; the settings page marks it and
says why, so remove it and register a narrower one. Deleting a policy revokes every identity it
issued, so withdrawing trust is immediate rather than "immediate in fifteen
minutes".

CI and scripts can also use the same surface over plain HTTP:

```sh
curl -H "Authorization: Bearer $ENVEIL_TOKEN" \
  https://enveil.example/api/v1/projects/acme-api/environments/prod/export > .env
```

### Kubernetes without a stored token

A pod proves who it is the same way: its service account token is an OIDC JWT,
issued by the cluster with `sub` = `system:serviceaccount:<namespace>:<name>`.
Point the CLI at a token file instead of letting it mint one:

```sh
ENVEIL_SERVER=https://enveil.example ENVEIL_ORG=acme \
ENVEIL_OIDC_TOKEN_FILE=/var/run/secrets/enveil/token \
  enveil k8s-sync -p smiet -e prod --secret smiet-env --restart smiet
```

`k8s-sync` exports the environment and writes it into the named Secret in the
pod's own namespace, with the pod's own service account. Afterwards the Secret
holds exactly the environment's keys: keys the environment lacks are removed.
It refuses an empty environment, writes nothing when nothing changed, and only
ever prints key names. The Secret must already exist (`kubectl create secret
generic smiet-env`), because a Role can limit `get` and `update` to one Secret
but not `create`. With `--restart`, the Deployment's pod template gets an
`enveil/<secret>` annotation holding the Secret's `resourceVersion`, so it
rolls once per new version, and a restart that failed is retried by the next
run instead of being forgotten. `--dry-run` lists what would change. Any failure
exits non-zero and leaves the Secret as it was. A CronJob, its service account
and a Role limited to that one Secret and Deployment are in
[`deploy/kubernetes/enveil-sync.yaml`](deploy/kubernetes/enveil-sync.yaml); the
image is built by [`crates/enveil-cli/Dockerfile`](crates/enveil-cli/Dockerfile).

A value several apps use, an SMTP password or a backup bucket key, can live
once in a project of its own (by convention one called `shared`) and be linked
into each app's environment instead of copied:

```sh
enveil link SMTP_PASSWORD -p smiet -e prod --from shared        # shared/prod:SMTP_PASSWORD
enveil link MAIL_PASS -p entitle -e prod --from shared/prod:SMTP_PASSWORD
enveil link SMTP_PASSWORD -p oxidt-mail -e prod --from shared --replace  # had a copy
```

`--replace` archives a copy the app already held and links in one
transaction, so a `k8s-sync` running meanwhile never writes the Secret without
the key; removing the link later keeps that archive for `rollback`.

Reads of the linked key (`get`, `pull`, `run`, `k8s-sync`, the MCP tools, the
token API) return the source's current value, so a rotation happens once. The
workload identity stays scoped to its own project and environment: it reads
the value through the link, not the `shared` project. Nothing is inherited, so
a key in `shared` that no app links to reaches no workload. `list` shows the
link and its source, never a value. Creating a link needs an admin or owner
with a person's login, since a link is a standing grant; it is recorded
(`secret_linked`), as is removing it with `enveil delete` (`secret_unlinked`).
A read through a link is recorded against the app's environment with the
source named, and "who has read this" on the source finds it. `set` on a
linked key is refused; change the value at the source. A source value that is
still linked to cannot be deleted, and the refusal lists the links. A link
points at a value, never at another link, and never across organizations.

Where the CLI gets its credential, first match wins: `ENVEIL_TOKEN`, then
`ENVEIL_OIDC_TOKEN_FILE`, then the `enveil login` keychain entry, then GitHub
Actions. The file comes before the keychain because naming it is explicit, and
a container usually has no keychain to ask.

Register the trust policy (Identities → Federated trust):

| Field | Value |
|---|---|
| Issuer | the cluster's `--service-account-issuer`, exactly, no trailing `/` |
| Subject | `system:serviceaccount:smiet:enveil-sync`, or `system:serviceaccount:smiet:*` for every account in the namespace (`system:serviceaccount:*` is refused) |
| Audience | the enveil server URL, e.g. `https://enveil.example`; the projected token's `audience` must be the same string |
| Project, environment | `smiet`, `prod`: the identity then cannot read `dev` |
| Capability | Read |

The cluster has to be an issuer the server can reach: it fetches
`<issuer>/.well-known/openid-configuration` and the `jwks_uri` named there,
anonymously, over https, without following redirects, and refuses private
addresses (including 100.64.0.0/10). A default k3s issuer,
`https://kubernetes.default.svc.cluster.local`, is not one. Set
`--service-account-issuer` to a public https URL (keep the old value as a second
`--service-account-issuer` so existing tokens stay valid),
`--service-account-jwks-uri` to `<issuer>/openid/v1/jwks`, and serve both paths
publicly, e.g. through the ingress to the API server with the
`system:service-account-issuer-discovery` ClusterRole bound to
`system:unauthenticated`. Both documents hold public keys only.

A token is exchanged once. Within one `enveil` process the identity from the
first exchange is reused, but a second process presenting the same file is
refused until the kubelet rotates it (after 80% of `expirationSeconds`). So
run one `enveil` command per pod, as the CronJob does, and keep
`restartPolicy: Never`: a Job's retry is then a new pod with a new token.

## Layout

| Path | What it is |
| --- | --- |
| `app/` | Dioxus 0.7 fullstack app: dashboard, MCP server, token API, auth |
| `crates/enveil-core/` | Domain types and rules — scopes, capabilities, audit actions. No database, no HTTP |
| `crates/enveil-cli/` | The `enveil` binary |
| `crates/enveil-proxy/` | The credential-injecting HTTPS proxy behind `enveil run --proxy`. No enveil client or server types |
| `deploy/kubernetes/` | Example CronJob and RBAC for `enveil k8s-sync` |

Auth, crypto and SMTP come from [oxidt-kit](https://github.com/oxidt/oxidt-kit) by
pinned tag, so a fix lands once rather than once per app.

## CI and releases

Every push and pull request runs `.github/workflows/ci.yml`. Pushing a `v<semver>`
tag runs `.github/workflows/release.yml`, which publishes the CLI binaries and the
installer as a GitHub release, and `.github/workflows/image.yml`, which publishes
the server image as `ghcr.io/hauju/enveil:<version>`. Run
`python3 scripts/notices.py` first if dependencies changed. To report a vulnerability, see
[SECURITY.md](SECURITY.md).

## Running it locally

Needs Rust (pinned toolchain), Dioxus CLI 0.7.10, Bun, Docker and `just`.

```sh
cd app
just bootstrap                       # writes .env with a fresh SESSION_SECRET
just encryption-key                  # put the result in .env as ENCRYPTION_KEY
# PostgreSQL and Mailpit, on the ports .env expects
POSTGRES_PORT=5432 MAILPIT_SMTP_PORT=1025 docker compose --profile standalone up -d
cd ..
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
# outside the repository, readable only by you
(umask 077; openssl rand -base64 32 > ~/enveil-new-key)
# store it where ENCRYPTION_KEY lives *before* rotating: the command prints only
# the key's id, never the key
NEW_ENCRYPTION_KEY=$(cat ~/enveil-new-key) enveil-server rotate-master-key
# then set ENCRYPTION_KEY to the new key, start the app and delete the file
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
