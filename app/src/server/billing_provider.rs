//! Application billing workflows: trusted catalog, owner authorization, checkout
//! reservations and transactional subscription reconciliation. HTTP belongs in
//! oxidt-stripe/oxidt-polar; entitlements belong in oxidt-billing.
use crate::{
    models::{AppError, org::Role},
    server::{db::Database, org_context::OrgContext, state::AppState},
};
use axum::{
    body::Bytes,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use billing::{Plan, Provider, Subscription};
use sqlx::Row;

#[derive(Clone)]
pub struct CatalogEntry {
    pub plan: Plan,
    pub product_id: String,
}

#[derive(Clone, Default)]
pub struct BillingConfig {
    pub provider: Option<Provider>,
    pub catalog: Vec<CatalogEntry>,
    pub stripe: Option<stripe::Client>,
    pub stripe_webhook_secret: Option<String>,
    pub polar: Option<polar::OrganizationClient>,
}

impl BillingConfig {
    pub fn load() -> Result<Self, AppError> {
        let value = |key: &str| std::env::var(key).ok().filter(|v| !v.trim().is_empty());
        let required = |key: &str| {
            value(key)
                .ok_or_else(|| AppError::Internal(format!("Missing billing configuration: {key}")))
        };
        let provider = match value("BILLING_PROVIDER").as_deref() {
            None | Some("none") => return Ok(Self::default()),
            Some("stripe") => Provider::Stripe,
            Some("polar") => Provider::Polar,
            _ => {
                return Err(AppError::Internal(
                    "BILLING_PROVIDER must be none, stripe or polar".into(),
                ));
            }
        };
        let prefix = if provider == Provider::Stripe {
            "STRIPE_PRICE"
        } else {
            "POLAR_PRODUCT"
        };
        let mut catalog = Vec::new();
        for plan in [Plan::Pro, Plan::Business, Plan::Enterprise] {
            if let Some(product_id) = value(&format!("{prefix}_{}", plan.key().to_uppercase())) {
                catalog.push(CatalogEntry { plan, product_id });
            }
        }
        validate_catalog(&catalog)?;
        let mut config = Self {
            provider: Some(provider),
            catalog,
            ..Self::default()
        };
        match provider {
            Provider::Stripe => {
                config.stripe = Some(
                    stripe::Client::new(
                        required("STRIPE_SECRET_KEY")?.into(),
                        &value("STRIPE_API_VERSION").unwrap_or_else(|| "2025-03-31.basil".into()),
                    )
                    .map_err(provider_error)?,
                );
                config.stripe_webhook_secret = Some(required("STRIPE_WEBHOOK_SECRET")?);
            }
            Provider::Polar => {
                required("POLAR_WEBHOOK_SECRET")?;
                config.polar = Some(
                    polar::OrganizationClient::new(
                        required("POLAR_ACCESS_TOKEN")?,
                        value("POLAR_SANDBOX").as_deref() == Some("true"),
                    )
                    .map_err(provider_error)?,
                );
            }
        }
        Ok(config)
    }

    pub fn tier_for(&self, product_id: Option<&str>) -> Option<String> {
        product_id
            .and_then(|id| self.catalog.iter().find(|p| p.product_id == id))
            .map(|p| p.plan.key().to_string())
    }
}

fn validate_catalog(catalog: &[CatalogEntry]) -> Result<(), AppError> {
    if catalog.is_empty() {
        return Err(AppError::Internal(
            "Configure at least one billing plan".into(),
        ));
    }
    let unique: std::collections::HashSet<_> = catalog.iter().map(|p| &p.product_id).collect();
    if unique.len() != catalog.len() {
        return Err(AppError::Internal(
            "Billing plans must have distinct product/price IDs".into(),
        ));
    }
    Ok(())
}

fn provider_error(error: impl std::fmt::Display) -> AppError {
    tracing::error!("Billing provider request failed: {error}");
    AppError::Internal("Billing provider unavailable. Please try again later.".into())
}

fn provider_key(provider: Provider) -> &'static str {
    match provider {
        Provider::Stripe => "stripe",
        Provider::Polar => "polar",
    }
}

fn terminal(subscription: &Subscription) -> bool {
    matches!(
        subscription.status.as_str(),
        "canceled" | "incomplete_expired"
    )
}

async fn lock_owner(
    db: &Database,
    ctx: &OrgContext,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, AppError> {
    ctx.require_role(Role::Owner)?;
    let mut tx = db.pool.begin().await?;
    sqlx::query("SELECT id FROM organizations WHERE id = $1 FOR UPDATE")
        .bind(ctx.org_id())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AppError::NotFound)?;
    let role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM organization_members WHERE org_id = $1 AND user_id = $2",
    )
    .bind(ctx.org_id())
    .bind(ctx.user_id())
    .fetch_optional(&mut *tx)
    .await?;
    if role.as_deref() != Some("owner") {
        return Err(AppError::Unauthorized);
    }
    Ok(tx)
}

/// A successful browser redirect grants nothing: only a verified webhook changes
/// subscription state. Return URLs and provider product IDs are server-owned.
pub async fn checkout(
    state: &AppState,
    ctx: &OrgContext,
    plan_key: &str,
) -> Result<String, AppError> {
    let config = &state.billing;
    let provider = config
        .provider
        .ok_or_else(|| AppError::Validation("Billing is not configured".into()))?;
    let entry = config
        .catalog
        .iter()
        .find(|p| p.plan.key() == plan_key)
        .ok_or_else(|| AppError::Validation("Unknown plan".into()))?;
    let mut tx = lock_owner(&state.db, ctx).await?;
    let current: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT subscription FROM organizations WHERE id = $1")
            .bind(ctx.org_id())
            .fetch_one(&mut *tx)
            .await?;
    if let Some(value) = current {
        let subscription: Subscription = serde_json::from_value(value).map_err(provider_error)?;
        if !terminal(&subscription) {
            return Err(AppError::Conflict(
                "Manage your existing subscription in the billing portal.".into(),
            ));
        }
    }
    sqlx::query("DELETE FROM billing_checkouts WHERE org_id = $1 AND expires_at < NOW() AND provider = 'stripe'")
        .bind(ctx.org_id())
        .execute(&mut *tx)
        .await?;
    let request_id = uuid::Uuid::new_v4();
    let inserted = sqlx::query("INSERT INTO billing_checkouts (org_id, provider, plan_key, request_id, expires_at) VALUES ($1, $2, $3, $4, NOW() + INTERVAL '25 hours') ON CONFLICT (org_id) DO NOTHING")
        .bind(ctx.org_id()).bind(provider_key(provider)).bind(plan_key).bind(request_id)
        .execute(&mut *tx).await?.rows_affected() == 1;
    // Persist the idempotency key before calling the provider. A timeout or crash
    // must leave it available for a retry, rather than create a second charge.
    tx.commit().await?;
    let mut tx = lock_owner(&state.db, ctx).await?;
    let pending = sqlx::query("SELECT provider, plan_key, request_id, session_url FROM billing_checkouts WHERE org_id = $1")
        .bind(ctx.org_id()).fetch_optional(&mut *tx).await?
        .ok_or_else(|| AppError::Conflict("Subscription changed. Refresh billing.".into()))?;
    if pending.get::<String, _>("provider") != provider_key(provider)
        || pending.get::<String, _>("plan_key") != plan_key
    {
        return Err(AppError::Conflict(
            "A checkout is already open for another plan. Complete it or wait for it to expire."
                .into(),
        ));
    }
    if let Some(url) = pending.get::<Option<String>, _>("session_url") {
        return Ok(url);
    }
    // Polar has no documented idempotency contract. On an ambiguous failure,
    // keep the reservation for operator reconciliation rather than charging twice.
    if provider == Provider::Polar && !inserted {
        return Err(AppError::Conflict(
            "Checkout is pending. Please contact support if no checkout opened.".into(),
        ));
    }
    let request_id: uuid::Uuid = pending.get("request_id");
    let return_url = format!(
        "{}/settings?billing_org={}",
        state.config.base_url.trim_end_matches('/'),
        ctx.org_id()
    );
    let org_id = ctx.org_id().to_string();
    let url = match provider {
        Provider::Stripe => {
            config
                .stripe
                .as_ref()
                .ok_or_else(|| provider_error("missing client"))?
                .checkout(stripe::Checkout {
                    price_id: &entry.product_id,
                    reference_id: &org_id,
                    customer_id: None,
                    success_url: &return_url,
                    cancel_url: &return_url,
                    idempotency_key: &request_id.to_string(),
                })
                .await
                .map_err(provider_error)?
                .url
        }
        Provider::Polar => config
            .polar
            .as_ref()
            .ok_or_else(|| provider_error("missing client"))?
            .checkout(&org_id, &entry.product_id, &return_url)
            .await
            .map_err(provider_error)?,
    };
    sqlx::query("UPDATE billing_checkouts SET session_url = $1 WHERE org_id = $2")
        .bind(&url)
        .bind(ctx.org_id())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(url)
}

pub async fn portal(state: &AppState, ctx: &OrgContext) -> Result<String, AppError> {
    let mut tx = lock_owner(&state.db, ctx).await?;
    let value: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT subscription FROM organizations WHERE id = $1")
            .bind(ctx.org_id())
            .fetch_one(&mut *tx)
            .await?;
    let sub: Subscription =
        serde_json::from_value(value.ok_or(AppError::NotFound)?).map_err(provider_error)?;
    if sub.customer_id.is_empty() || state.billing.provider != Some(sub.provider) {
        return Err(AppError::Validation(
            "Billing portal unavailable for this subscription".into(),
        ));
    }
    let return_url = format!(
        "{}/settings?billing_org={}",
        state.config.base_url.trim_end_matches('/'),
        ctx.org_id()
    );
    let url = match sub.provider {
        Provider::Stripe => {
            state
                .billing
                .stripe
                .as_ref()
                .ok_or_else(|| provider_error("missing client"))?
                .portal(&sub.customer_id, &return_url)
                .await
                .map_err(provider_error)?
                .url
        }
        Provider::Polar => state
            .billing
            .polar
            .as_ref()
            .ok_or_else(|| provider_error("missing client"))?
            .portal(&sub.customer_id, &return_url)
            .await
            .map_err(provider_error)?,
    };
    tx.commit().await?;
    Ok(url)
}

pub async fn stripe_webhook(state: AppState, headers: HeaderMap, body: Bytes) -> Response {
    if state.billing.provider != Some(Provider::Stripe) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let (Some(secret), Some(client)) =
        (&state.billing.stripe_webhook_secret, &state.billing.stripe)
    else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let header = headers
        .get("stripe-signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let event = match stripe::verify_event(secret, header, &body, chrono::Utc::now().timestamp()) {
        Ok(event) => event,
        Err(stripe::Error::Event) => return StatusCode::BAD_REQUEST.into_response(),
        Err(_) => return StatusCode::UNAUTHORIZED.into_response(),
    };
    match reconcile_stripe(&state.db, event, &state.billing, |id| async move {
        client.subscription(&id).await
    })
    .await
    {
        Ok(()) => StatusCode::OK.into_response(),
        Err(e) => {
            tracing::error!("Stripe reconciliation failed: {e}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Fetch current provider state under the tenant row lock. Out-of-order event
/// snapshots (including events generated in the same second) cannot roll it back.
async fn reconcile_stripe<F, Fut>(
    db: &Database,
    event: stripe::Event,
    config: &BillingConfig,
    fetch: F,
) -> Result<(), AppError>
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Result<stripe::Subscription, stripe::Error>>,
{
    if !matches!(
        event.kind.as_str(),
        "customer.subscription.created"
            | "customer.subscription.updated"
            | "customer.subscription.deleted"
            | "customer.subscription.paused"
            | "customer.subscription.resumed"
    ) {
        return Ok(());
    }
    let Some(id) = event.data.object["id"].as_str() else {
        return Err(AppError::Validation("Missing subscription ID".into()));
    };
    let Some(org_id) = event.data.object["metadata"]["reference_id"]
        .as_str()
        .and_then(|id| uuid::Uuid::parse_str(id).ok())
    else {
        return Ok(());
    };
    let mut tx = db.pool.begin().await?;
    let Some(row) = sqlx::query("SELECT subscription FROM organizations WHERE id = $1 FOR UPDATE")
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await?
    else {
        return Ok(());
    };
    let claimed = sqlx::query("INSERT INTO billing_webhook_events (provider, id) VALUES ('stripe', $1) ON CONFLICT DO NOTHING")
        .bind(&event.id).execute(&mut *tx).await?.rows_affected();
    if claimed == 0 {
        return Ok(());
    }
    let fresh = fetch(id.to_string()).await.map_err(provider_error)?;
    if fresh.id != id
        || fresh
            .metadata
            .get("reference_id")
            .and_then(|id| uuid::Uuid::parse_str(id).ok())
            != Some(org_id)
    {
        return Err(AppError::Validation(
            "Subscription organization mismatch".into(),
        ));
    }
    let previous: Option<serde_json::Value> = row.get("subscription");
    if let Some(value) = previous {
        let previous: Subscription = serde_json::from_value(value).map_err(provider_error)?;
        // A late event from a retired subscription must not replace its successor.
        if (previous.provider != Provider::Stripe || previous.subscription_id != fresh.id)
            && (!terminal(&previous) || !matches!(fresh.status.as_str(), "active" | "trialing"))
        {
            tx.commit().await?;
            return Ok(());
        }
    }
    let normalized = Subscription {
        provider: Provider::Stripe,
        tier: config.tier_for(fresh.price_id()),
        current_period_end: fresh.period_end_ms(),
        subscription_id: fresh.id,
        customer_id: fresh.customer,
        status: fresh.status,
        updated_at: chrono::Utc::now().to_rfc3339(),
    };
    sqlx::query("UPDATE organizations SET subscription = $1, updated_at = NOW() WHERE id = $2")
        .bind(serde_json::to_value(normalized).map_err(provider_error)?)
        .bind(org_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM billing_checkouts WHERE org_id = $1")
        .bind(org_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::{
        org,
        test_support::{seed_user, test_state},
    };
    use sqlx::PgPool;

    fn catalog() -> BillingConfig {
        BillingConfig {
            provider: Some(Provider::Stripe),
            catalog: vec![CatalogEntry {
                plan: Plan::Pro,
                product_id: "price_pro".into(),
            }],
            ..BillingConfig::default()
        }
    }
    fn event(event_id: &str, org: uuid::Uuid, sub: &str) -> stripe::Event {
        serde_json::from_value(serde_json::json!({"id":event_id, "type":"customer.subscription.updated", "data":{"object":{
            "id":sub, "metadata":{"reference_id":org.to_string()}, "status":"active"
        }}})).unwrap()
    }
    fn fresh(org: uuid::Uuid, sub: &str, status: &str, price: &str) -> stripe::Subscription {
        serde_json::from_value(serde_json::json!({"id":sub, "customer":"cus_team", "status":status,
            "metadata":{"reference_id":org.to_string()}, "items":{"data":[{"price":{"id":price}, "current_period_end":1_800_000_000}]}
        })).unwrap()
    }
    async fn stored(db: &Database, ctx: &OrgContext) -> Subscription {
        org::get(db, ctx).await.unwrap().subscription.unwrap()
    }

    #[test]
    fn duplicate_prices_and_unlisted_products_fail_closed() {
        assert!(validate_catalog(&[]).is_err());
        let config = catalog();
        assert!(validate_catalog(&[config.catalog[0].clone(), config.catalog[0].clone()]).is_err());
        assert_eq!(config.tier_for(Some("price_unlisted")), None);
        assert_eq!(config.tier_for(None), None);
        assert_eq!(config.tier_for(Some("price_pro")), Some("pro".into()));
    }

    #[sqlx::test]
    async fn retries_are_atomic_and_duplicate_events_do_not_fetch_again(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "stripe-owner").await;
        let team = org::create(&db, owner, "Stripe team").await.unwrap();
        let ctx = OrgContext::resolve(&db, owner, team.id).await.unwrap();
        let config = catalog();
        assert!(
            reconcile_stripe(
                &db,
                event("evt_retry", team.id, "sub_1"),
                &config,
                |_| async { Err(stripe::Error::Api(503)) }
            )
            .await
            .is_err()
        );
        let receipts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM billing_webhook_events")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(
            receipts, 0,
            "a failed fetch must leave the delivery retryable"
        );
        reconcile_stripe(
            &db,
            event("evt_retry", team.id, "sub_1"),
            &config,
            |_| async { Ok(fresh(team.id, "sub_1", "active", "price_pro")) },
        )
        .await
        .unwrap();
        assert!(stored(&db, &ctx).await.grants_access());
        reconcile_stripe(
            &db,
            event("evt_retry", team.id, "sub_1"),
            &config,
            |_| async { panic!("duplicate events must not fetch or change state") },
        )
        .await
        .unwrap();
        assert!(stored(&db, &ctx).await.grants_access());
    }

    #[sqlx::test]
    async fn current_provider_state_wins_over_delayed_event_and_unknown_prices_revoke(
        pool: PgPool,
    ) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "current").await;
        let team = org::create(&db, owner, "Current team").await.unwrap();
        let ctx = OrgContext::resolve(&db, owner, team.id).await.unwrap();
        let config = catalog();
        // Event claims active; provider's current state is already canceled.
        reconcile_stripe(
            &db,
            event("evt_late", team.id, "sub_1"),
            &config,
            |_| async { Ok(fresh(team.id, "sub_1", "canceled", "price_pro")) },
        )
        .await
        .unwrap();
        assert_eq!(stored(&db, &ctx).await.status, "canceled");
        reconcile_stripe(
            &db,
            event("evt_unknown", team.id, "sub_1"),
            &config,
            |_| async { Ok(fresh(team.id, "sub_1", "active", "price_unlisted")) },
        )
        .await
        .unwrap();
        let sub = stored(&db, &ctx).await;
        assert!(!sub.grants_access());
        assert_eq!(billing::seat_limit(Some(&sub)), Some(1));
    }

    #[sqlx::test]
    async fn tenant_mismatch_and_retired_subscriptions_cannot_overwrite_current_plan(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "isolation").await;
        let team = org::create(&db, owner, "Scoped team").await.unwrap();
        let ctx = OrgContext::resolve(&db, owner, team.id).await.unwrap();
        let config = catalog();
        assert!(
            reconcile_stripe(
                &db,
                event("evt_bad", team.id, "sub_1"),
                &config,
                |_| async { Ok(fresh(uuid::Uuid::new_v4(), "sub_1", "active", "price_pro")) }
            )
            .await
            .is_err()
        );
        assert!(org::get(&db, &ctx).await.unwrap().subscription.is_none());
        reconcile_stripe(
            &db,
            event("evt_new", team.id, "sub_new"),
            &config,
            |_| async { Ok(fresh(team.id, "sub_new", "active", "price_pro")) },
        )
        .await
        .unwrap();
        reconcile_stripe(
            &db,
            event("evt_old", team.id, "sub_old"),
            &config,
            |_| async { Ok(fresh(team.id, "sub_old", "canceled", "price_pro")) },
        )
        .await
        .unwrap();
        assert_eq!(stored(&db, &ctx).await.subscription_id, "sub_new");
    }

    #[sqlx::test]
    async fn only_current_owner_can_manage_billing_and_pending_checkout_is_reused(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let member = seed_user(&db, "member").await;
        let outsider = seed_user(&db, "outsider").await;
        let team = org::create(&db, owner, "Permissions").await.unwrap();
        org::add_member(&db, team.id, member, Role::Admin)
            .await
            .unwrap();
        let owner_ctx = OrgContext::resolve(&db, owner, team.id).await.unwrap();
        let admin_ctx = OrgContext::resolve(&db, member, team.id).await.unwrap();
        assert!(OrgContext::resolve(&db, outsider, team.id).await.is_err());
        let mut state = test_state(db.clone());
        state.billing = catalog();
        assert!(matches!(
            checkout(&state, &admin_ctx, "pro").await,
            Err(AppError::Unauthorized)
        ));
        assert!(matches!(
            portal(&state, &admin_ctx).await,
            Err(AppError::Unauthorized)
        ));
        assert!(matches!(
            checkout(&state, &owner_ctx, "attacker_price").await,
            Err(AppError::Validation(_))
        ));
        sqlx::query("INSERT INTO billing_checkouts (org_id, provider, plan_key, request_id, session_url) VALUES ($1, 'stripe', 'pro', $2, 'https://checkout.stripe.com/existing')")
            .bind(team.id).bind(uuid::Uuid::new_v4()).execute(&db.pool).await.unwrap();
        assert_eq!(
            checkout(&state, &owner_ctx, "pro").await.unwrap(),
            "https://checkout.stripe.com/existing"
        );
        // A context resolved before an ownership change must not retain authority.
        sqlx::query(
            "UPDATE organization_members SET role = 'admin' WHERE org_id = $1 AND user_id = $2",
        )
        .bind(team.id)
        .bind(owner)
        .execute(&db.pool)
        .await
        .unwrap();
        assert!(matches!(
            checkout(&state, &owner_ctx, "pro").await,
            Err(AppError::Unauthorized)
        ));
    }
}
