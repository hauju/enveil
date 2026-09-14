use dioxus::prelude::*;

use crate::components::dashboard_shell::DashboardShell;
use crate::components::navbar::Navbar;
use crate::pages::dashboard::Dashboard;
use crate::pages::docs::{DocsPage, DocsShell};
use crate::pages::home::Home;
use crate::pages::invite::InvitePage;
use crate::pages::legal::{Impressum, Privacy, Terms};
use crate::pages::login::LoginPage;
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

    #[layout(DashboardShell)]
        #[route("/dashboard")]
        Dashboard {},
        #[route("/settings?:billing_org")]
        Settings { billing_org: String },
    #[end_layout]

    #[layout(DocsShell)]
        #[redirect("/docs", || Route::DocsPage { slug: vec!["getting-started".into(), "introduction".into()] })]
        #[route("/docs/:..slug")]
        DocsPage { slug: Vec<String> },
}
