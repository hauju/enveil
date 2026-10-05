//! Invitation email delivery.
//!
//! The invitation token is emailed and never returned to the inviting admin:
//! an invitation is a credential, and routing it through the inviter's browser
//! would put a live one into their history, logs, and screen-share.

use crate::models::AppError;
use crate::server::state::AppState;

/// Send an invitation link to `email`.
///
/// The link points at `/invite/{token}`, which redeems it once the recipient is
/// signed in.
pub async fn send_invitation(
    state: &AppState,
    org_name: &str,
    email: &str,
    token: &str,
) -> Result<(), AppError> {
    let base = state.config.base_url.trim_end_matches('/');
    let link = format!("{base}/invite/{token}");

    let smtp_config = smtp::SmtpConfig {
        from: state.config.smtp_from.clone(),
        host: state.config.smtp_host.clone(),
        port: state.config.smtp_port,
        user: state.secrets.smtp_user.clone(),
        password: state.secrets.smtp_password.clone(),
        security: state.config.smtp_security,
    };

    let client = smtp::AsyncSmtpClientImpl::new(smtp_config)
        .map_err(|e| AppError::Internal(format!("Failed to create SMTP client: {e}")))?;

    let to: smtp::Mailbox = email
        .parse()
        .map_err(|e| AppError::Validation(format!("Invalid email: {e}")))?;

    // The organization name is attacker-influenced (any admin can rename their
    // org), so it is escaped before going into HTML.
    let org = html_escape(org_name);
    let link = html_escape(&link);
    let subject = "You've been invited to join";
    let instruction = "Open the link below to accept. You'll be asked to sign in first.";
    let join = "Join";
    let expiry = "This invitation expires in 7 days. If you weren't expecting it, you can ignore this email.";
    let body = format!(
        "<h2>{subject} {org}</h2><p>{instruction}</p><p><a href=\"{link}\">{join} {org}</a></p><p>{expiry}</p>"
    );

    let message = smtp::Email::builder(to)
        .subject(format!("{subject} {org_name}"))
        .body(body)
        .build();

    smtp::AsyncSmtpClient::send_email(&client, message)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to send invitation: {e}")))?;

    Ok(())
}

pub(super) fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn organization_names_cannot_inject_markup() {
        // Any admin can rename their org, so the name reaching an invitee's
        // inbox is attacker-influenced text.
        let escaped = html_escape(r#"<script>alert('x')</script>"#);
        assert!(!escaped.contains("<script>"));
        assert!(escaped.contains("&lt;script&gt;"));

        let attr = html_escape(r#"" onmouseover="steal()"#);
        assert!(!attr.contains(r#"""#));
        assert!(attr.contains("&quot;"));
    }
}
