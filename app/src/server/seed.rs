//! `enveil seed-demo` — a local development fixture.
//!
//! Creates a user, a project with the default environments, a couple of
//! secrets, and a machine identity scoped to `dev`, then prints the token. It
//! exists so the CLI and an MCP client can be exercised against a real server
//! without clicking through sign-up first.
//!
//! Debug builds only: it is compiled out of `--release`, so there is no path by
//! which a deployment can be made to mint a credential from the command line.

use enveil_core::identity::{Capability, Principal, Scope};

use crate::models::AppError;
use crate::server::org_context::OrgContext;
use crate::server::state::AppState;
use crate::server::{machine_identity, org, project, secret, user};

pub async fn run(state: &AppState) -> Result<(), AppError> {
    let email = "demo@example.test";

    // Reuse the demo user across runs so repeated seeding does not accumulate
    // organizations.
    let existing = user::find_by_email(&state.db, email).await?;
    let user_id = match existing {
        Some(user) => user.id,
        None => {
            // Accounts normally arrive through the auth store's login flow;
            // there is no sign-up to run here, so the row goes in directly.
            let id = uuid::Uuid::new_v4();
            sqlx::query("INSERT INTO users (id, sub, email) VALUES ($1, $2, $3)")
                .bind(id)
                .bind(format!("seed-{email}"))
                .bind(email)
                .execute(&state.db.pool)
                .await?;
            org::create_personal(&state.db, id, email).await?;
            id
        }
    };

    let ctx = OrgContext::resolve_or_personal(&state.db, user_id, None).await?;

    let slug = "demo-api";
    let project = match project::get_by_slug(&state.db, &ctx, slug).await {
        Ok(project) => project,
        Err(AppError::NotFound) => {
            project::create(
                &state.db,
                &ctx,
                "Demo API",
                Some("Seeded by `enveil seed-demo`"),
                &state.secrets.encryption_key,
            )
            .await?
        }
        Err(other) => return Err(other),
    };

    let environments = project::environments(&state.db, &ctx, project.id).await?;
    let dev = environments
        .iter()
        .find(|e| e.slug == "dev")
        .ok_or_else(|| AppError::Internal("seeded project has no dev environment".into()))?;
    let prod = environments
        .iter()
        .find(|e| e.slug == "prod")
        .ok_or_else(|| AppError::Internal("seeded project has no prod environment".into()))?;

    let actor = Principal::User(user_id);
    for (environment, url) in [
        (dev, "postgres://demo:demo@localhost/demo_dev"),
        (prod, "postgres://demo:demo@localhost/demo_prod"),
    ] {
        secret::set(
            &state.db,
            &ctx,
            actor,
            project.id,
            environment.id,
            "DATABASE_URL",
            url,
            &state.secrets.encryption_key,
            None,
        )
        .await?;
    }
    secret::set(
        &state.db,
        &ctx,
        actor,
        project.id,
        dev.id,
        "STRIPE_KEY",
        "sk_test_seeded",
        &state.secrets.encryption_key,
        None,
    )
    .await?;

    let minted = machine_identity::create(
        &state.db,
        &ctx,
        "seed-agent",
        &[Scope {
            project_id: project.id,
            environment_id: Some(dev.id),
            capability: Capability::Write,
        }],
        None,
        None,
        None,
    )
    .await?;

    println!("Seeded project '{}' ({}).", project.name, project.slug);
    println!("Environments: dev, staging, prod. Secrets seeded in dev and prod.");
    println!();
    println!("Machine identity 'seed-agent', scoped to dev (read+write):");
    println!();
    println!("  export ENVEIL_TOKEN={}", minted.token);
    println!();
    println!("The token is not stored and will not be shown again.");
    Ok(())
}
