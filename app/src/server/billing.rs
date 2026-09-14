//! Polar billing: webhook ingestion → organization subscription state, plus a
//! gating helper for premium features.
//!
//! Subscriptions belong to organizations. Checkout must set the subscription
//! `metadata.reference_id` to the **organization** id — not the user id — so
//! webhooks can link a subscription back to the thing being billed. A team buys
//! one plan covering its members; a solo customer buys it on their personal
//! org, which every user has.

use axum::Extension;
use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::Deserialize;

use crate::models::AppError;
use crate::models::subscription::SubscriptionInfo;
use crate::server::db::Database;
use crate::server::org_context::OrgContext;
use crate::server::security::{IpRateLimiter, ip_rate_limit};
use crate::server::state::AppState;

pub fn billing_router(pool: sqlx::PgPool, trust_proxy_headers: bool) -> Router {
    let limiter = IpRateLimiter::shared_per_minute(pool, "webhooks", 120, trust_proxy_headers);
    Router::new()
        .route("/webhooks/polar", post(polar_webhook))
        .route(
            "/webhooks/stripe",
            post(crate::server::billing_provider::stripe_webhook),
        )
        .layer(axum::middleware::from_fn(ip_rate_limit))
        .layer(Extension(limiter))
}

/// Require the caller's organization to hold an active subscription, else
/// `402 Payment Required`.
///
/// Takes an [`OrgContext`] rather than a subscription so a gate cannot be
/// written against an org the caller was never verified to belong to:
/// `billing::require_active(&db, &ctx).await?;`
pub async fn require_active(db: &Database, ctx: &OrgContext) -> Result<(), AppError> {
    let org = crate::server::org::get(db, ctx).await?;
    gate(&org.subscription)
}

/// The gating rule itself, split out so it can be reasoned about and tested
/// without a database round trip.
pub fn gate(subscription: &Option<SubscriptionInfo>) -> Result<(), AppError> {
    match subscription {
        Some(s) if s.grants_access() => Ok(()),
        _ => Err(AppError::SubscriptionRequired(
            "An active subscription is required.".to_string(),
        )),
    }
}

/// Seats included in the current plan. `None` means unlimited.
///
/// Read from the tier recorded on the subscription. Unknown or absent tiers get
/// the free allowance rather than unlimited: failing closed on a plan we cannot
/// identify is the safer direction for a limit.
///
/// Unlimited is `None` rather than a huge number, so "no ceiling" is a case
/// every caller must handle instead of a sentinel that compares oddly.
pub fn seat_limit(subscription: &Option<SubscriptionInfo>) -> Option<i64> {
    billing::seat_limit(subscription.as_ref())
}

/// Refuse to commit another seat once the plan's allowance is spent.
///
/// Counts pending invitations as committed, so an org cannot promise seats it
/// has not paid for and discover the shortfall only when people accept.
pub async fn require_seat_available(db: &Database, ctx: &OrgContext) -> Result<(), AppError> {
    let org = crate::server::org::get(db, ctx).await?;
    let Some(limit) = seat_limit(&org.subscription) else {
        return Ok(());
    };
    let committed = crate::server::org::seats_committed(db, ctx.org_id()).await?;

    if committed >= limit {
        return Err(AppError::SubscriptionRequired(format!(
            "This plan includes {limit} seat(s), and {committed} are already in use. \
             Upgrade to add more."
        )));
    }
    Ok(())
}

// Lenient view of Polar's subscription payload: we only read what we persist, so
// unrelated schema changes don't break ingestion.
#[derive(Debug, Deserialize)]
struct SubscriptionData {
    id: String,
    /// When Polar last changed this subscription; `created_at` for a brand-new
    /// one. The ordering key: a delivery describing an older state than what
    /// is stored is dropped, whichever order the network delivered them in.
    #[serde(default)]
    modified_at: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    customer_id: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    current_period_end: Option<String>,
    #[serde(default)]
    metadata: SubscriptionMeta,
    #[serde(default)]
    product: Option<ProductData>,
}

#[derive(Debug, Default, Deserialize)]
struct SubscriptionMeta {
    /// Set to the organization ID at checkout.
    #[serde(default)]
    reference_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProductData {
    #[serde(default)]
    metadata: serde_json::Value,
}

async fn polar_webhook(state: AppState, headers: HeaderMap, body: Bytes) -> Response {
    if state.billing.provider != Some(billing::Provider::Polar) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let Some(secret) = state.secrets.polar_webhook_secret.as_deref() else {
        tracing::warn!("received Polar webhook but POLAR_WEBHOOK_SECRET is not configured");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };

    if let Err(e) = polar::verify_webhook(secret, &headers, &body) {
        tracing::warn!("Polar webhook signature verification failed: {e}");
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let mut event: polar::PolarWebhookEvent = match serde_json::from_slice(&body) {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!("could not parse Polar webhook body: {e}");
            return StatusCode::BAD_REQUEST.into_response();
        }
    };

    // The signature just verified covers this id, so it is present and
    // Polar's own; it is what makes a redelivery recognisable.
    let Some(webhook_id) = headers
        .get("webhook-id")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty())
    else {
        tracing::warn!("Polar webhook without a webhook-id header");
        return StatusCode::BAD_REQUEST.into_response();
    };

    // Provider metadata cannot choose entitlements; resolve only configured products.
    let product_id = event.data["product_id"]
        .as_str()
        .or_else(|| event.data["product"]["id"].as_str());
    let tier = state.billing.tier_for(product_id);
    if event.data.is_object() {
        event.data["product"] = serde_json::json!({"metadata": {"tier": tier}});
    }

    match event.r#type.as_str() {
        "subscription.created"
        | "subscription.updated"
        | "subscription.active"
        | "subscription.canceled"
        | "subscription.revoked"
        | "subscription.uncanceled" => {
            if let Err(e) = apply_subscription(&state.db, webhook_id, event.data).await {
                tracing::error!("failed to apply Polar subscription event: {e}");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        }
        other => tracing::info!("ignoring Polar event: {other}"),
    }

    StatusCode::OK.into_response()
}

/// Apply one delivery, exactly once and never backwards.
///
/// The delivery id and the organization's row change in one transaction: a
/// retry of a delivery we already applied finds its id and does nothing, and a
/// delivery we failed to apply leaves no id behind, so Polar's retry gets a
/// clean run. Within that, the event's own timestamp is compared to the stored
/// one, so a late delivery of an older state (a `canceled` overtaken by an
/// `active`, or the reverse) cannot roll the organization back.
async fn apply_subscription(
    db: &Database,
    webhook_id: &str,
    data: serde_json::Value,
) -> Result<(), AppError> {
    let data: SubscriptionData = serde_json::from_value(data)
        .map_err(|e| AppError::Validation(format!("bad subscription payload: {e}")))?;

    let Some(reference_id) = data.metadata.reference_id.as_deref() else {
        tracing::warn!(subscription_id = %data.id, "subscription event without reference_id; cannot link to an organization");
        return Ok(());
    };
    let Ok(org_id) = uuid::Uuid::parse_str(reference_id) else {
        tracing::warn!(
            reference_id,
            "subscription reference_id is not a valid organization id"
        );
        return Ok(());
    };

    let tier = data
        .product
        .as_ref()
        .and_then(|p| p.metadata.get("TIER").or_else(|| p.metadata.get("tier")))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    // Provider revision time is required; arrival time cannot order state.
    let event_time = data
        .modified_at
        .or(data.created_at)
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(&t).ok())
        .map(|t| t.with_timezone(&chrono::Utc))
        .ok_or_else(|| {
            AppError::Validation("Missing Polar subscription revision timestamp".into())
        })?
        .to_rfc3339();

    let info = SubscriptionInfo {
        provider: billing::Provider::Polar,
        subscription_id: data.id,
        customer_id: data.customer_id.unwrap_or_default(),
        status: data.status.unwrap_or_else(|| "unknown".to_string()),
        tier,
        current_period_end: polar::parse_polar_timestamp_to_ms(&data.current_period_end),
        updated_at: event_time.clone(),
    };

    let mut tx = db.pool.begin().await?;
    let previous: Option<Option<serde_json::Value>> =
        sqlx::query_scalar("SELECT subscription FROM organizations WHERE id = $1 FOR UPDATE")
            .bind(org_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(previous) = previous else {
        return Ok(());
    };
    let claimed = sqlx::query("INSERT INTO billing_webhook_events (provider, id) VALUES ('polar', $1) ON CONFLICT DO NOTHING")
        .bind(webhook_id).execute(&mut *tx).await?.rows_affected();
    if claimed == 0 {
        return Ok(());
    }
    if let Some(previous) = previous {
        let previous: SubscriptionInfo = serde_json::from_value(previous)
            .map_err(|_| AppError::Internal("Invalid stored subscription".into()))?;
        let previous_time = chrono::DateTime::parse_from_rfc3339(&previous.updated_at)
            .map_err(|_| AppError::Internal("Invalid stored subscription revision".into()))?;
        let incoming_time = chrono::DateTime::parse_from_rfc3339(&info.updated_at)
            .map_err(|_| AppError::Validation("Invalid subscription revision".into()))?;
        let different = previous.provider != billing::Provider::Polar
            || previous.subscription_id != info.subscription_id;
        if (different
            && (!matches!(previous.status.as_str(), "canceled" | "incomplete_expired")
                || !info.is_active()))
            || incoming_time < previous_time
            || (incoming_time == previous_time && !previous.is_active() && info.is_active())
        {
            tx.commit().await?;
            return Ok(());
        }
    }
    sqlx::query("UPDATE organizations SET subscription = $1, updated_at = NOW() WHERE id = $2")
        .bind(
            serde_json::to_value(info)
                .map_err(|_| AppError::Internal("Invalid subscription".into()))?,
        )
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
    use crate::server::db::Database;
    use crate::server::org_context::OrgContext;
    use crate::server::test_support::seed_user;
    use sqlx::PgPool;

    fn event(reference_id: &str, status: &str) -> serde_json::Value {
        serde_json::json!({
            "id": "sub_test",
            "modified_at": "2026-09-06T00:00:00Z",
            "customer_id": "cus_test",
            "status": status,
            "current_period_end": "2027-01-01T00:00:00Z",
            "metadata": { "reference_id": reference_id },
            "product": { "metadata": { "TIER": "pro" } },
        })
    }

    fn event_at(reference_id: &str, status: &str, modified_at: &str) -> serde_json::Value {
        let mut e = event(reference_id, status);
        e["modified_at"] = serde_json::json!(modified_at);
        e
    }

    async fn status_of(db: &Database, owner: uuid::Uuid, org_id: uuid::Uuid) -> Option<String> {
        let ctx = OrgContext::resolve(db, owner, org_id).await.unwrap();
        crate::server::org::get(db, &ctx)
            .await
            .unwrap()
            .subscription
            .map(|s| s.status)
    }

    #[sqlx::test]
    async fn a_subscription_event_lands_on_the_organization(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "billing").await;
        let team = crate::server::org::create(&db, owner, "Acme")
            .await
            .unwrap();

        apply_subscription(&db, "wh-1", event(&team.id.to_string(), "active"))
            .await
            .unwrap();

        let ctx = OrgContext::resolve(&db, owner, team.id).await.unwrap();
        let stored = crate::server::org::get(&db, &ctx)
            .await
            .unwrap()
            .subscription
            .unwrap();
        assert_eq!(stored.subscription_id, "sub_test");
        assert_eq!(stored.customer_id, "cus_test");
        assert_eq!(stored.status, "active");
        assert_eq!(
            stored.tier.as_deref(),
            Some("pro"),
            "tier is read from product metadata"
        );
        assert!(
            stored.current_period_end.is_some(),
            "the period end is parsed to millis"
        );
        assert!(
            gate(&Some(stored)).is_ok(),
            "an active subscription unlocks gating"
        );
    }

    #[sqlx::test]
    async fn a_cancelled_subscription_closes_the_gate(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "cancel").await;
        let team = crate::server::org::create(&db, owner, "Acme")
            .await
            .unwrap();

        apply_subscription(&db, "wh-1", event(&team.id.to_string(), "active"))
            .await
            .unwrap();
        apply_subscription(&db, "wh-2", event(&team.id.to_string(), "canceled"))
            .await
            .unwrap();

        let ctx = OrgContext::resolve(&db, owner, team.id).await.unwrap();
        let stored = crate::server::org::get(&db, &ctx)
            .await
            .unwrap()
            .subscription
            .unwrap();
        assert_eq!(stored.status, "canceled", "the later event wins");
        assert!(
            matches!(gate(&Some(stored)), Err(AppError::SubscriptionRequired(_))),
            "a cancelled subscription must fail the gate"
        );
    }

    #[sqlx::test]
    async fn an_unlinkable_event_is_ignored_rather_than_failing(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "unlinkable").await;
        let team = crate::server::org::create(&db, owner, "Acme")
            .await
            .unwrap();

        // Polar retries failed webhooks, so events we can't attribute must be
        // accepted and dropped rather than 500ing forever.
        apply_subscription(&db, "wh-1", event("not-a-uuid", "active"))
            .await
            .unwrap();
        // Well-formed but unknown: a webhook must not be able to conjure a tenant.
        apply_subscription(
            &db,
            "wh-2",
            event(&uuid::Uuid::new_v4().to_string(), "active"),
        )
        .await
        .unwrap();

        let mut no_reference = event(&team.id.to_string(), "active");
        no_reference["metadata"] = serde_json::json!({});
        apply_subscription(&db, "wh-3", no_reference).await.unwrap();

        let ctx = OrgContext::resolve(&db, owner, team.id).await.unwrap();
        assert!(
            crate::server::org::get(&db, &ctx)
                .await
                .unwrap()
                .subscription
                .is_none(),
            "no organization should have been touched"
        );
        let orgs: i64 = sqlx::query_scalar("SELECT count(*) FROM organizations")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(orgs, 1, "a webhook must not create an organization");
    }

    #[sqlx::test]
    async fn a_malformed_payload_is_a_validation_error(pool: PgPool) {
        let db = Database::from_pool(pool);
        let err = apply_subscription(&db, "wh-1", serde_json::json!({ "nonsense": true }))
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Validation(_)));
    }

    #[test]
    fn gating_rejects_a_missing_subscription() {
        assert!(matches!(
            gate(&None),
            Err(AppError::SubscriptionRequired(_))
        ));
    }

    #[test]
    fn an_unrecognised_plan_gets_the_free_allowance_not_unlimited() {
        let with_tier = |tier: Option<&str>| {
            Some(SubscriptionInfo {
                provider: billing::Provider::Polar,
                subscription_id: "s".into(),
                customer_id: "c".into(),
                status: "active".into(),
                tier: tier.map(str::to_string),
                current_period_end: None,
                updated_at: "now".into(),
            })
        };

        assert_eq!(seat_limit(&with_tier(Some("pro"))), Some(5));
        assert_eq!(seat_limit(&with_tier(Some("business"))), Some(25));
        assert_eq!(
            seat_limit(&with_tier(Some("enterprise"))),
            None,
            "unlimited"
        );
        // Failing closed: a tier we cannot identify must not mean unlimited.
        assert_eq!(seat_limit(&with_tier(Some("mystery-plan"))), Some(1));
        assert_eq!(seat_limit(&with_tier(None)), Some(1));
        assert_eq!(
            seat_limit(&None),
            Some(1),
            "no subscription is the free tier"
        );
    }

    #[sqlx::test]
    async fn an_inactive_subscription_confers_no_seats(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "lapsed").await;
        let team = crate::server::org::create(&db, owner, "Acme")
            .await
            .unwrap();

        apply_subscription(&db, "wh-1", event(&team.id.to_string(), "canceled"))
            .await
            .unwrap();
        let ctx = OrgContext::resolve(&db, owner, team.id).await.unwrap();
        let org = crate::server::org::get(&db, &ctx).await.unwrap();

        // A cancelled pro plan is not a pro plan.
        assert_eq!(seat_limit(&org.subscription), Some(1));
    }

    #[sqlx::test]
    async fn seats_are_capped_by_the_plan_and_count_pending_invites(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let team = crate::server::org::create(&db, owner, "Acme")
            .await
            .unwrap();
        let ctx = OrgContext::resolve(&db, owner, team.id).await.unwrap();

        // Free tier: the owner alone fills the single seat.
        assert_eq!(
            crate::server::org::seats_used(&db, team.id).await.unwrap(),
            1
        );
        assert!(matches!(
            require_seat_available(&db, &ctx).await,
            Err(AppError::SubscriptionRequired(_))
        ));

        apply_subscription(&db, "wh-1", event(&team.id.to_string(), "active"))
            .await
            .unwrap();
        assert!(
            require_seat_available(&db, &ctx).await.is_ok(),
            "pro plan has room"
        );

        // Fill the remaining four seats with invitations, not members.
        for i in 0..4 {
            crate::server::org::create_invite(
                &db,
                &ctx,
                &format!("invitee{i}@example.test"),
                crate::models::org::Role::Member,
            )
            .await
            .unwrap();
        }

        assert_eq!(
            crate::server::org::seats_committed(&db, team.id)
                .await
                .unwrap(),
            5
        );
        // Outstanding invitations hold their seats, so the org cannot promise
        // more than it has paid for.
        assert!(matches!(
            require_seat_available(&db, &ctx).await,
            Err(AppError::SubscriptionRequired(_))
        ));
    }

    #[sqlx::test]
    async fn a_redelivered_event_is_applied_once(pool: PgPool) {
        // Polar retries on any non-2xx and may redeliver on its own. The same
        // webhook-id must not apply twice, even if the retried body differs.
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "redelivery").await;
        let team = crate::server::org::create(&db, owner, "Acme")
            .await
            .unwrap();

        apply_subscription(&db, "wh-same", event(&team.id.to_string(), "active"))
            .await
            .unwrap();
        apply_subscription(&db, "wh-same", event(&team.id.to_string(), "canceled"))
            .await
            .unwrap();

        assert_eq!(
            status_of(&db, owner, team.id).await.as_deref(),
            Some("active")
        );
    }

    #[sqlx::test]
    async fn a_late_older_event_does_not_roll_the_organization_back(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "reordered").await;
        let team = crate::server::org::create(&db, owner, "Acme")
            .await
            .unwrap();
        let org = team.id.to_string();

        // Delivered in order: active, then canceled.
        apply_subscription(
            &db,
            "wh-1",
            event_at(&org, "active", "2026-09-01T10:00:00Z"),
        )
        .await
        .unwrap();
        apply_subscription(
            &db,
            "wh-2",
            event_at(&org, "canceled", "2026-09-01T11:00:00Z"),
        )
        .await
        .unwrap();
        assert_eq!(
            status_of(&db, owner, team.id).await.as_deref(),
            Some("canceled")
        );

        // A delivery describing the earlier state arrives late.
        apply_subscription(
            &db,
            "wh-3",
            event_at(&org, "active", "2026-09-01T10:30:00Z"),
        )
        .await
        .unwrap();
        assert_eq!(
            status_of(&db, owner, team.id).await.as_deref(),
            Some("canceled"),
            "an older state must not overwrite a newer one"
        );

        // And in the other direction: the newer state wins whenever it arrives.
        apply_subscription(
            &db,
            "wh-4",
            event_at(&org, "active", "2026-09-01T12:00:00Z"),
        )
        .await
        .unwrap();
        assert_eq!(
            status_of(&db, owner, team.id).await.as_deref(),
            Some("active")
        );
    }
}
