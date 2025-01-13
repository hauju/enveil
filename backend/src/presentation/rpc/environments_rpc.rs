use crate::application::commands;
use crate::domain::{AppState, EnvironmentForCreate};

use crate::presentation::Result;
use tracing::debug;

use super::params::ParamsForCreate;

pub async fn create_environment(
    state: AppState,
    params: ParamsForCreate<EnvironmentForCreate>,
) -> Result<String> {
    debug!("CREATE_ENVIRONMENT");
    let ParamsForCreate { data } = params;
    println!(" Creating environment: {:?}", data);

    let env_id = commands::add_environment(&state.db).await?;
    Ok(env_id)
}
