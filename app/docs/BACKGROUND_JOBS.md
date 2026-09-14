# Background jobs

Both starters run a PostgreSQL-backed worker alongside the web server. Migrations create the queue automatically; no Redis or extra service is required. Each replica runs one worker. Queue code stays in `src/server/jobs.rs` so application handlers, transactions and ownership are easy to customize.

## Try it

Sign in, open Settings, and find **Background jobs**. Schedule an email now, in one minute, or in one hour. It is sent to your signed-in account, in the selected language. Local SMTP delivers to Mailpit. Refresh to see the result; failed jobs have a Retry button. The view shows your newest 50 jobs and never exposes another user's jobs or job payloads. The example is limited to five new emails per account per hour.

The daily maintenance task removes completed jobs older than seven days. Failed jobs remain available for diagnosis. It uses a UTC date key, so multiple replicas enqueue one maintenance job per day. After an outage the current day's maintenance is scheduled on startup; missed daily runs are not replayed.

## Add a handler

Add a serializable variant to `Task`, its label in `Task::kind`, and its handler in `execute`. Enqueue in the same transaction as the domain change:

```rust
let mut tx = state.db.pool.begin().await?;
// Persist your application change using &mut *tx here.
crate::server::jobs::enqueue(
    &mut tx,
    Some(user_id),
    crate::server::jobs::Task::ExampleEmail { locale },
    chrono::Utc::now() + chrono::Duration::minutes(5),
    Some("my-stable-domain-event-id"),
).await?;
tx.commit().await?;
```

`dedupe_key` is globally unique while its row exists. Scope keys by event type and tenant. Duplicate enqueue requests leave the existing job unchanged. Extend `schedule` for recurring application work, using database time and stable interval keys like the maintenance example. The bundled scheduler is an interval example, not a cron-expression parser.

## Delivery and recovery

Claims use `FOR UPDATE SKIP LOCKED` and increment attempts atomically. A claim lasts 90 seconds; each handler has a 60-second timeout. A random lease token prevents an old worker from acknowledging a newer claim. Expired claims are reclaimed automatically, including marking the final expired attempt as failed. Delivery failures retry after 10, 20, 40 and 80 seconds, then stop after five attempts. Manual retry resets the attempt budget for an owned failed job.

Delivery is **at least once**. SMTP can accept a message before a worker dies, so retries can send duplicates. Make domain handlers idempotent and use provider idempotency keys where supported. Queue deduplication does not make external side effects exactly once. Keep credentials and large files out of payloads; reference application records instead. Completed payloads are cleared.

SIGTERM stops new claims and lets the active attempt finish. Configure your deployment to allow at least 75 seconds for graceful shutdown. If it terminates sooner, the next worker recovers after the lease expires.

Safe error categories appear in Settings and job IDs/reasons are logged. An operator can inspect system failures directly:

```sql
SELECT id, kind, attempts, last_error, created_at
FROM background_jobs WHERE status = 'failed' ORDER BY created_at DESC;
```

OTP and organization invitation emails retain their immediate request flow. Their language is localized. The queued email is a separate end-to-end example. Scheduled billing reconciliation is not included; add it only with provider-specific identity checks and ordering rules.
