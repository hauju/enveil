# oxconf

Generated from Oxidt Teams. Your application is in `app/`; its 6 bundled Rust dependencies are in `crates/`. This project builds independently of the purchased bundle.

## Start

Install Rust (the pinned toolchain includes WASM), Dioxus CLI 0.7.10, Bun, Docker and just. Start Docker, then run from this directory:

```sh
just init
just assets
just serve
```

Open http://localhost:8080. Sign in with your email; find its one-time code in Mailpit at http://localhost:8096. PostgreSQL migrations run automatically when the app starts. The generated `app/.env` already contains a unique session secret; do not run bootstrap again or commit this file. The checked-in `.env.example` has no secret.

The local PostgreSQL username, password and database are `oxconf`. The port is 5496. Stop local services with `cd app && docker compose down`. These development ports are shared defaults; stop other template instances before starting this one.

Edit public company details in `app/src/company.rs` and page content in `app/src/pages/legal.rs`. Legal text remains marked as a placeholder even when company details were supplied. Replace that text before clearing the preview flag. Branding is initialized to your display name; fonts, images and page copy are yours to customize.

## Build and check

```sh
cargo check -p oxconf --no-default-features --features server
cargo check -p oxconf --target wasm32-unknown-unknown --no-default-features --features web
just check
docker build -f app/Dockerfile -t oxconf .
```

Run `just check` after `just init`: the generated app justfile loads `app/.env` automatically; tests need that PostgreSQL role and permission to create test databases. First Cargo resolution prunes unused registry entries from the copied lockfile while preserving version pins.

`app/README.md` contains template-specific details. Keep `app/.sqlx`, `.cargo/config.toml` and the local crates when moving the project. `oxidt-source.json` records the source template and bundled crate names; merge future updates deliberately. Setup does not initialize Git, connect billing providers or deploy the app.

`just safelist` regenerates auth CSS classes with Bun. The setup CLI is not included or required by this application.
