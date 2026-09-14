# oxconf

A fullstack Dioxus 0.7 application with PostgreSQL, self-owned email-code login and passkeys, optional FerrisKey, organization memberships/invitations/roles, plan-based seat limits, API keys, MCP/OAuth access, a waitlist, and Stripe or Polar subscriptions. It consumes the eight bundled crates by local path.

## Run locally

From this directory, with Rust, Dioxus CLI 0.7.10, Bun, Docker and `just` installed:

```sh
docker compose up -d
just bootstrap
bun install
bunx @tailwindcss/cli -i tailwind.css -o assets/tailwind.css
dx serve --addr 127.0.0.1
```

Open `http://localhost:8080`. PostgreSQL runs on localhost:5496; local SMTP uses localhost:1096; Mailpit is at `http://localhost:8096`. Compose services bind to loopback. The local database credentials in `.env.example` are development-only.

Sign in with a code from Mailpit. The first login creates a user and personal organization. Settings includes organization creation/selection, membership management, passkeys, API keys, and organization billing. SMTP must be configured for login and invitation email in production. Use a unique session secret, HTTPS, secure cookies, suitable registration controls, and your own legal pages.

`AUTH_MODE=local` is the default. For shared-identity deployments, use `AUTH_MODE=ferriskey` and configure its realm/client. An optional compose profile and bootstrap script are provided; the FerrisKey console uses port 8090, which conflicts with the separate marketing storefront if both run on their default ports.

## Billing

Billing starts disabled. Follow [billing setup](docs/BILLING.md) to configure Stripe or Polar. Plans and provider IDs are configured on the server; only the organization's current owner can initiate checkout or open its portal. A successful checkout redirect does not grant access. Webhooks commit subscription state and event receipts atomically.

## Build and validate

SQL migrations are embedded and applied at startup. Committed `.sqlx` metadata plus the root `.cargo/config.toml` allow compilation without a database. If you move this template out of the bundle, copy that configuration and update path dependencies. Regenerate the SQL cache after changing macro queries with `SQLX_OFFLINE=false cargo sqlx prepare -- --no-default-features --features server` against a migrated development database.

```sh
cargo check -p oxconf --no-default-features --features server
cargo check -p oxconf --target wasm32-unknown-unknown --no-default-features --features web
# Use an isolated local PostgreSQL role allowed to CREATE DATABASE.
DATABASE_URL=postgres://oxconf:oxconf@localhost:5496/oxconf cargo test -p oxconf --no-default-features --features server
```

Build each template with its explicit server or web feature set. Both provide PostgreSQL passkey stores.

Build the Docker image from the **workspace root**:

```sh
docker build -f app/Dockerfile -t my-teams-app .
docker run --rm -p 8080:8080 --env-file /path/to/production.env my-teams-app
```

Production DATABASE_URL must point to a database reachable from the container. The image compiles the server/client, embeds migrations, serves the Dioxus public bundle, and runs as an unprivileged user.

The upstream MIT license is preserved in `LICENSE`. This is an application foundation: the dashboard, legal copy, plan names, branding and product-specific workflows are yours to customize.

## Legal components and company details

Edit `src/company.rs` once to set the public operator name, postal address, contact email and optional phone, representative, registration details and VAT ID. This configuration is compiled into the browser too; it must contain only public information.

- `components/legal_page.rs`: shared page title, optional update date, preview notice and article layout.
- `components/imprint_details.rs`: company facts with optional sections omitted when unset.
- `components/legal_footer.rs`: company name and typed Impressum/Terms/Privacy links, reused in public, login and dashboard layouts.
- `pages/legal.rs`: editable Terms, Privacy and Impressum page composition. Public routes are `/legal/terms`, `/legal/privacy` and `/legal/impressum`, including in coming-soon mode.

The included text and company fields are placeholders. Replace the legal content for your product, add any applicable disclosures directly to the page, then set `LEGAL_CONTENT_IS_PLACEHOLDER` to `false`. Set `LEGAL_UPDATED` to the actual publication date. When changing accepted terms, also bump the server's `TOS_VERSION` environment variable; editing the display date does not trigger reacceptance.

Keep these components in the template so buyers can customize the markup without changing a shared crate.

## Logo

`assets/oxidt-logo.svg` is the original Oxidt mark. It supplies the favicon, hero and login branding; `components/brand_logo.rs` reuses it in navigation and dashboard layouts. Replace that SVG with your own logo when branding a generated app. Installed-app PNG icons are separate assets under `assets/pwa/`.

Run `just safelist` after updating oxidt-auth. It reads the local Cargo dependency and regenerates auth CSS tokens with Bun; Python is not required.

## Background jobs and localization

Settings includes a PostgreSQL-backed background email example with scheduling, automatic retries and an owner-scoped job history. A daily maintenance job cleans completed history. See [background jobs](docs/BACKGROUND_JOBS.md) for transactional enqueue, recovery and handler extension.

English/German interface and authentication copy, persistent browser language selection, and localized transactional emails are included. See [localization](docs/LOCALIZATION.md) for catalogs and content boundaries.
