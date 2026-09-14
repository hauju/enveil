# Organization billing

Billing is optional and belongs to the PostgreSQL teams template. Oxidt Solo has user-owned workflows; setting billing environment variables does not add team billing to it. The separate marketing repository configures the one-time €199 purchase and GitHub access delivery.

## Stripe

Create recurring Stripe prices for the tiers you sell, then configure the application environment:

```dotenv
BILLING_PROVIDER=stripe
STRIPE_SECRET_KEY=sk_test_...
STRIPE_WEBHOOK_SECRET=whsec_...
STRIPE_API_VERSION=2025-03-31.basil
STRIPE_PRICE_PRO=price_...
# STRIPE_PRICE_BUSINESS=price_...
# STRIPE_PRICE_ENTERPRISE=price_...
```

Each tier needs a distinct price ID. Unconfigured tiers are omitted from the UI. The example catalog grants Pro 5 seats, Business 25, Enterprise unlimited; free organizations have 1 seat. Change `oxidt-billing` for your own entitlements. The hosted checkout presents the actual amount and currency from Stripe; no browser input can choose arbitrary prices or redirect URLs.

Configure Stripe's customer portal with the products, changes and cancellation behavior you want to allow. It provides hosted payment-method, subscription and invoice management. Use the same tested API version for webhook snapshot events and register `POST /webhooks/stripe` for:

- `customer.subscription.created`
- `customer.subscription.updated`
- `customer.subscription.deleted`
- `customer.subscription.paused`
- `customer.subscription.resumed`

For local test mode, `stripe listen --forward-to localhost:8080/webhooks/stripe` prints a signing secret for that listener. Use that secret in the local application. Complete checkout through **Settings → organization → Billing** so the organization reference is set on the subscription. A generic Stripe CLI fixture without the app's metadata will be ignored.

The server authenticates raw webhook bytes and retrieves the current subscription while holding the organization's database row lock. That avoids ordering bugs, including two events produced in the same second. Unknown prices, multiple base items, past-due, unpaid, paused and canceled subscriptions do not grant premium access. Scheduled period-end cancellations remain active until Stripe changes the actual subscription status.

Checkout reserves one pending session per organization. Retries reuse the persisted idempotency key and successful session URL. Existing nonterminal subscriptions use the portal, which avoids creating a second subscription as an upgrade. Provider failures return errors and leave events retryable. Event IDs commit with subscription state and are retained for deduplication.

## Polar

```dotenv
BILLING_PROVIDER=polar
POLAR_ACCESS_TOKEN=polar_...
POLAR_WEBHOOK_SECRET=...
POLAR_SANDBOX=true
POLAR_PRODUCT_PRO=...
# POLAR_PRODUCT_BUSINESS=...
# POLAR_PRODUCT_ENTERPRISE=...
```

Use recurring products in the selected environment. Register `POST /webhooks/polar` for subscription created, updated, active, canceled, revoked and uncanceled events. The app verifies Standard Webhooks signatures and maps product IDs through the configured catalog; provider product metadata cannot choose a paid tier.

Checkout sets `external_customer_id` and `metadata.reference_id` to the organization ID. Customers are not found by email, because one person can own several independent organizations. Revision timestamps reject delayed older events; equal revisions cannot restore access after revocation. Missing revision timestamps fail ingestion rather than being treated as current.

Polar does not expose a documented checkout idempotency contract used here. If creating a checkout has an ambiguous timeout, the reservation remains pending. An operator should inspect that organization's Polar checkout/subscriptions before clearing the corresponding `billing_checkouts` row; do not blindly retry creation. Normal successful retries reuse the saved URL. Polar reservations require operator reconciliation if the session expires or creation fails; they are not automatically replaced. Stripe reservations expire after 25 hours, beyond its default 24-hour session lifetime.

## Permissions and operations

Only the current owner can create checkout or open the customer portal; admin/member roles cannot. Membership is resolved from the session and checked again under the row lock. Portal customer IDs come from the organization's saved subscription, never from request parameters. Webhooks cannot create organizations, and events for retired subscriptions cannot overwrite a live successor.

Only one provider is configured per deployment. Switching providers requires a deliberate subscription migration; old provider events are disabled and provider mismatches cannot overwrite a live subscription. Do not switch environment keys against an existing production billing database.

Premium endpoints call `server::billing::require_active(&db, &ctx)`. Invitation creation counts pending invitations against the seat allowance. Configure tax collection, trial, discount, proration and cancellation policies in the provider for your product; these are not silently inferred by the template.

Monitor webhook failures and replay failed deliveries from the provider. This template does not include a background reconciliation worker; prolonged missed webhooks can leave state stale. Raw event bodies and secrets are not stored. Billing event receipts can grow over time; choose a retention/archive policy only after considering replay and subscription history.

## Test before enabling live mode

Complete a test-mode checkout, confirm the correct organization gets its tier, replay the webhook, open the portal, change/cancel the plan, and confirm access and seat behavior. Verify a different organization and a non-owner cannot manage that subscription. The automated suite covers request contracts, signature tampering/replay tolerance, transaction retries, event deduplication, current-state reconciliation, unknown plans, stale subscriptions and tenant permissions. It does not claim to have charged a live account.

Provider references: [Stripe Checkout](https://docs.stripe.com/api/checkout/sessions/create), [Stripe customer portal](https://docs.stripe.com/api/customer_portal/sessions/create), [Stripe webhooks](https://docs.stripe.com/webhooks), [Polar Checkout](https://polar.sh/docs/api-reference/checkouts/create-session).
