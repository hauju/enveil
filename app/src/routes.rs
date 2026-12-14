use dioxus::prelude::*;

use crate::components::dashboard_shell::DashboardShell;
use crate::components::navbar::Navbar;
use crate::pages::approvals::Approvals;
use crate::pages::audit::Audit;
use crate::pages::dashboard::Dashboard;
use crate::pages::device::DevicePage;
use crate::pages::docs::{DocsPage, DocsShell};
use crate::pages::home::Home;
use crate::pages::identities::Identities;
use crate::pages::invite::InvitePage;
use crate::pages::legal::{Impressum, Privacy, Terms};
use crate::pages::login::LoginPage;
use crate::pages::projects::{ProjectDetail, Projects};
use crate::pages::secret_detail::SecretDetail;
use crate::pages::settings::Settings;

#[derive(Debug, Clone, Routable, PartialEq)]
#[rustfmt::skip]
pub enum Route {
    #[layout(Navbar)]
        #[route("/")]
        Home {},
        #[route("/legal/terms")]
        Terms {},
        #[route("/legal/privacy")]
        Privacy {},
        #[route("/legal/impressum")]
        Impressum {},
    #[end_layout]

    #[route("/login?:redirect_url")]
    LoginPage { redirect_url: String },

    // Outside every layout: the recipient may not be signed in yet, and the
    // dashboard shell assumes they are.
    #[route("/invite/:token")]
    InvitePage { token: String },

    // Where `enveil login --device` sends the user (RFC 8628). Outside the
    // dashboard shell for the same reason as the invitation page.
    #[route("/device?:user_code")]
    DevicePage { user_code: String },

    #[layout(DashboardShell)]
        #[route("/dashboard")]
        Dashboard {},
        #[route("/projects")]
        Projects {},
        #[route("/projects/:slug")]
        ProjectDetail { slug: String },
        #[route("/projects/:slug/secrets/:secret")]
        SecretDetail { slug: String, secret: String },
        #[route("/identities")]
        Identities {},
        #[route("/approvals?:request&:organization")]
        Approvals { request: String, organization: String },
        // Both query parameters empty means the unfiltered feed.
        #[route("/audit?:secret_key&:project")]
        Audit { secret_key: String, project: String },
        #[route("/settings")]
        Settings {},
    #[end_layout]

    #[layout(DocsShell)]
        #[redirect("/docs", || Route::DocsPage { slug: vec!["getting-started".into(), "introduction".into()] })]
        #[route("/docs/:..slug")]
        DocsPage { slug: Vec<String> },
}
