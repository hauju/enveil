use crate::app::*;
use crate::components::*;
use crate::pages::*;
use dioxus::prelude::*;

#[derive(Debug, Clone, Routable, PartialEq)]
#[rustfmt::skip]
#[allow(clippy::empty_line_after_outer_attr)]
pub enum Route {
  
    #[layout(Navbar)]
        #[route("/")]
        Home {},
        #[route("/feedback")]
        FeedbackPage {},
    #[end_layout]
    #[layout(ApplicationShell)]
        #[route("/dashboard")]
        Dashboard {},
        #[route("/projects/new")]
        NewProjectPage {},
        #[route("/subscription")]
        SubscriptionPage {},
    #[end_layout]
    #[layout(ProjectShell)]
        #[route("/projects/:project_id")]
        ProjectPage { project_id: String },
        #[route("/projects/:project_id/settings")]
        ProjectSettingsPage { project_id: String },
        #[route("/projects/:project_id/envs/new")]
        CreateEnvironmentPage { project_id: String },
        #[route("/projects/:project_id/envs/:environment_id")]
        EditEnvironmentPage { project_id: String, environment_id: String },
        #[route("/projects/:project_id/secrets")]
        SecretsPage { project_id: String },
        #[route("/projects/:project_id/files")]
        FilesPage { project_id: String },
        #[route("/projects/:project_id/files/:file_id")]
        FilesDetailsPage { project_id: String, file_id: String },
    #[end_layout]
    #[route("/:..route")]
    PageNotFound { route: Vec<String> },
}
