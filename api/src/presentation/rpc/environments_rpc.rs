use crate::domain::AppState;
use crate::domain::NewEnvironmentForProject;
use crate::presentation::Result;

use tracing::debug;

use super::params::ParamsForCreate;

pub async fn create_environment(
    state: AppState,
    params: NewEnvironmentForProject,
) -> Result<String> {
    debug!("CREATE_ENVIRONMENT");
    println!("CREATE_ENVIRONMENT");
    let ParamsForCreate { data } = params;
    debug!(" Creating environment: {:?}", data);

    let env_id = crate::application::add_environment_for_project(
        &state.db,
        &data.project_id,
        data.new_environment,
    )
    .await?;
    Ok(env_id)
}
