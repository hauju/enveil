use dioxus::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, thiserror::Error)]
pub enum AppError {
    #[error("Not found")]
    NotFound,

    #[error("Validation error: {0}")]
    Validation(String),

    #[error("Unauthorized")]
    Unauthorized,

    /// The caller is known and a member, but this action is reserved for a
    /// higher role. The message is shown as-is, so it names what is refused.
    #[error("{0}")]
    Forbidden(String),

    #[error("Conflict: {0}")]
    Conflict(String),

    #[error("Internal error: {0}")]
    Internal(String),

    #[error("Limit exceeded: {0}")]
    LimitExceeded(String),

    #[error("Read budget exceeded: {0}")]
    ReadBudgetExceeded(String),

    #[error("Code invalid or expired. Try again or request a new code.")]
    VerificationRequired,

    #[error("{0}")]
    ProxyHostNotAllowed(String),

    #[error("{key} cannot be injected into {slot}. A person can allow it with: {command}")]
    ProxySlotDenied {
        key: String,
        slot: String,
        command: String,
    },

    /// A secret needs a person's approval before the proxy injects it for this
    /// agent. `id` is the waiting request; the agent retries once it is decided.
    #[error("Approval needed to use {key} at {host}")]
    ApprovalPending {
        id: String,
        key: String,
        host: String,
    },
}

impl AppError {
    /// Stable public reasons: clients must not branch on translated messages.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::Validation(_) => "validation_failed",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden(_) => "forbidden",
            Self::Conflict(_) => "conflict",
            Self::Internal(_) => "internal_error",
            Self::LimitExceeded(_) => "rate_limit_exceeded",
            Self::ReadBudgetExceeded(_) => "read_budget_exceeded",
            Self::VerificationRequired => "verification_required",
            Self::ProxyHostNotAllowed(_) => "proxy_host_not_allowed",
            Self::ProxySlotDenied { .. } => "proxy_slot_denied",
            Self::ApprovalPending { .. } => "approval_pending",
        }
    }

    pub fn retryable(&self) -> bool {
        matches!(self, Self::LimitExceeded(_) | Self::ReadBudgetExceeded(_))
    }

    pub fn details(&self) -> serde_json::Value {
        serde_json::json!({ "reason": self.reason(), "retryable": self.retryable() })
    }

    /// HTTP status this error should be reported as.
    ///
    /// Defined once, and deliberately not behind `#[cfg(feature = "server")]`:
    /// both the Axum response path and the server-function path need it, and
    /// having two copies is how they drift.
    pub fn status_code(&self) -> u16 {
        match self {
            AppError::NotFound => 404,
            AppError::Validation(_) => 400,
            AppError::Unauthorized => 401,
            AppError::Forbidden(_)
            | AppError::ProxyHostNotAllowed(_)
            | AppError::ProxySlotDenied { .. } => 403,
            AppError::Conflict(_) => 409,
            AppError::Internal(_) => 500,
            AppError::LimitExceeded(_) | AppError::ReadBudgetExceeded(_) => 429,
            AppError::VerificationRequired | AppError::ApprovalPending { .. } => 403,
        }
    }
}

impl From<AppError> for ServerFnError {
    fn from(err: AppError) -> Self {
        // Built directly rather than via `ServerFnError::new`, which hardcodes
        // 500. Without this every business-rule refusal — payment required, not
        // found, unauthorized — reaches the client as a server fault: the client
        // cannot tell "you need to upgrade" from "we broke", and the error is
        // logged at ERROR level as if something were wrong with the server.
        ServerFnError::ServerError {
            message: err.to_string(),
            code: err.status_code(),
            details: Some(err.details()),
        }
    }
}

/// What to show a person when a server function fails. `ServerFnError`'s own
/// `Display` wraps the message in call details and the debug-printed `details`.
pub fn error_text(error: &ServerFnError) -> String {
    match error {
        ServerFnError::ServerError { message, .. } => message.clone(),
        ServerFnError::Request(_) => {
            "Could not reach the server. Check your connection and try again.".to_string()
        }
        other => other.to_string(),
    }
}

#[cfg(feature = "server")]
impl axum::response::IntoResponse for AppError {
    fn into_response(self) -> axum::response::Response {
        use axum::http::StatusCode;

        let status =
            StatusCode::from_u16(self.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);

        let body = serde_json::json!({
            "error": self.to_string(),
            "reason": self.reason(),
            "retryable": self.retryable(),
        });

        (status, axum::Json(body)).into_response()
    }
}

#[cfg(feature = "server")]
impl From<sqlx::Error> for AppError {
    fn from(err: sqlx::Error) -> Self {
        // A unique violation means the caller asked for something that already
        // exists — a conflict, not a server fault, and worth a distinguishable
        // status. Everything else stays opaque on purpose: database messages
        // name tables, columns, and constraints, which is not detail to hand
        // back over HTTP. The specifics go to the log.
        if let sqlx::Error::Database(ref db_err) = err
            && db_err.is_unique_violation()
        {
            tracing::warn!("PostgreSQL unique violation: {err}");
            return AppError::Conflict("That already exists.".to_string());
        }

        tracing::error!("PostgreSQL error: {err}");
        AppError::Internal("Database error".to_string())
    }
}

#[cfg(feature = "server")]
impl From<uuid::Error> for AppError {
    fn from(err: uuid::Error) -> Self {
        AppError::Validation(format!("Invalid ID: {err}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn business_rule_refusals_keep_their_status_through_server_functions() {
        let cases = [
            (AppError::NotFound, 404),
            (AppError::Unauthorized, 401),
            (AppError::Forbidden("no".into()), 403),
            (AppError::Conflict("exists".into()), 409),
            (AppError::Validation("bad".into()), 400),
            (AppError::LimitExceeded("slow down".into()), 429),
            (AppError::ReadBudgetExceeded("slow down".into()), 429),
            (AppError::VerificationRequired, 403),
            (
                AppError::ApprovalPending {
                    id: "id".into(),
                    key: "KEY".into(),
                    host: "api.example.test".into(),
                },
                403,
            ),
            (AppError::Internal("boom".into()), 500),
        ];

        for (err, expected) in cases {
            let text = err.to_string();
            let expected_details = err.details();
            match ServerFnError::from(err) {
                ServerFnError::ServerError {
                    code,
                    message,
                    details,
                } => {
                    assert_eq!(code, expected, "wrong status for {message}");
                    assert_eq!(message, text);
                    assert_eq!(details, Some(expected_details));
                }
                other => panic!("expected a ServerError, got {other:?}"),
            }
        }
    }

    #[test]
    fn people_see_the_message_without_the_call_details() {
        let error = ServerFnError::from(AppError::NotFound);
        assert!(error.to_string().contains("details"));
        assert_eq!(error_text(&error), "Not found");
    }
}
