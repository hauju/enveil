use std::sync::Arc;

use axum::{
    extract::State,
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use pilax_core::domain::{EnvironmentId, EnvironmentToCreateForProject, ProjectId};
// use environments_rpc::create_environment;
use crate::application;
use serde::Deserialize;
use serde_json::{from_value, json, to_value, Value};
use tracing::debug;

use crate::{domain::AppState, Error, Result};

#[derive(Deserialize)]
struct Rpcreq {
    id: Option<Value>,
    method: String,
    params: Option<Value>,
}

pub fn routes(state: AppState) -> Router {
    Router::new()
        .route("/rpc", post(rpc_handler))
        .with_state(state)
}

async fn rpc_handler(State(state): State<AppState>, Json(rpc_req): Json<Rpcreq>) -> Response {
    // -- Create the RPC Info
    let rpc_info = RpcInfo {
        id: rpc_req.id.clone(),
        method: rpc_req.method.clone(),
    };

    let mut res = _rpc_handler(state, rpc_req).await.into_response();
    // Note: Here, add the capture RpcInfo (RPC ID and method) into the Axum response to be used
    //       later in the `mw_res_map` for reqLineLogging, and eventual JSON-RPC error serialization.
    res.extensions_mut().insert(Arc::new(rpc_info));
    res
}

async fn _rpc_handler(state: AppState, rpc_req: Rpcreq) -> Result<Json<Value>> {
    let Rpcreq {
        id: rpc_id,
        method: rpc_method,
        params: rpc_params,
    } = rpc_req;

    let result_json: Value = match rpc_method.as_str() {
        // -- Environment RPC methods.
        "get_environments" => {
            debug!("GET_ENVIRONMENTS");
            let params = rpc_params.ok_or(Error::RpcMissingParams)?;
            let req: ProjectId = from_value(params)?;
            let response = application::get_environments(state, req)
                .await
                .map_err(|_| Error::RpcFailJsonParams("get_environments".into()))?;
            to_value(response)?
        }
        "get_environment" => {
            debug!("GET_ENVIRONMENT");
            let params = rpc_params.ok_or(Error::RpcMissingParams)?;
            let req: EnvironmentId = from_value(params)?;
            let response = application::get_environment(state, req)
                .await
                .map_err(|_| Error::RpcFailJsonParams("get_environment".into()))?;
            to_value(response)?
        }
        "create_environment" => {
            debug!("CREATE_ENVIRONMENT");
            let params = rpc_params.ok_or(Error::RpcMissingParams)?;
            let req: EnvironmentToCreateForProject = from_value(params)?;
            let response = application::add_environment_for_project(state, req)
                .await
                .map_err(|_| Error::RpcFailJsonParams("create_environment".into()))?;
            to_value(response)?
        }
        "update_environment" => {
            debug!("UPDATE_ENVIRONMENT");
            let params = rpc_params.ok_or(Error::RpcMissingParams)?;
            let req = from_value(params)?;
            let response = application::update_environment(state, req)
                .await
                .map_err(|_| Error::RpcFailJsonParams("update_environment".into()))?;
            to_value(response)?
        }
        "delete_environment" => {
            let params = rpc_params.ok_or(Error::RpcMissingParams)?;
            debug!("DELETE_ENVIRONMENT");
            let req = from_value(params)?;
            let response = application::delete_environment(state, req)
                .await
                .map_err(|_| Error::RpcFailJsonParams("delete_environment".into()))?;
            to_value(response)?
        }
        // -- Projects RPC methods.
        "create_project" => {
            debug!("CREATE_PROJECT");
            let params = rpc_params.ok_or(Error::RpcMissingParams)?;
            let req = from_value(params)?;
            let response = application::add_project(state, req)
                .await
                .map_err(|_| Error::RpcFailJsonParams("create_project".into()))?;
            to_value(response)?
        }
        "get_projects" => {
            debug!("GET_PROJECTS");
            let response = application::get_projects(state)
                .await
                .map_err(|_| Error::RpcFailJsonParams("get_projects".into()))?;
            to_value(response)?
        }
        "get_project" => {
            debug!("GET_PROJECT");
            let params = rpc_params.ok_or(Error::RpcMissingParams)?;
            let req = from_value(params)?;
            let response = application::get_project_by_id(state, req)
                .await
                .map_err(|_| Error::RpcFailJsonParams("get_project".into()))?;
            to_value(response)?
        }
        "update_project" => {
            debug!("UPDATE_PROJECT");
            let params = rpc_params.ok_or(Error::RpcMissingParams)?;
            let req = from_value(params)?;
            let response = application::update_project(state, req)
                .await
                .map_err(|_| Error::RpcFailJsonParams("update_project".into()))?;
            to_value(response)?
        }
        "delete_project" => {
            debug!("DELETE_PROJECT");
            let params = rpc_params.ok_or(Error::RpcMissingParams)?;
            let req = from_value(params)?;
            let response = application::delete_project(state, req)
                .await
                .map_err(|_| Error::RpcFailJsonParams("delete_project".into()))?;
            to_value(response)?
        }
        // -- Files RPC methods.
        "create_file" => {
            debug!("CREATE_FILE");
            let params = rpc_params.ok_or(Error::RpcMissingParams)?;
            let req = from_value(params)?;
            let response = application::add_file_to_project(state, req)
                .await
                .map_err(|_| Error::RpcFailJsonParams("create_file".into()))?;
            to_value(response)?
        }
        "get_files" => {
            debug!("GET_FILES");
            let params = rpc_params.ok_or(Error::RpcMissingParams)?;
            let req = from_value(params)?;
            let response = application::get_files(state, req)
                .await
                .map_err(|_| Error::RpcFailJsonParams("get_files".into()))?;
            to_value(response)?
        }
        "get_file" => {
            debug!("GET_FILE");
            let params = rpc_params.ok_or(Error::RpcMissingParams)?;
            let req = from_value(params)?;
            let response = application::get_file(state, req)
                .await
                .map_err(|_| Error::RpcFailJsonParams("get_file".into()))?;
            to_value(response)?
        }

        // -- Secrets RPC methods.
        "create_secret" => {
            debug!("CREATE_SECRET");
            let params = rpc_params.ok_or(Error::RpcMissingParams)?;
            let req = from_value(params)?;
            let response = application::create_secret(state, req)
                .await
                .map_err(|_| Error::RpcFailJsonParams("create_secret".into()))?;
            to_value(response)?
        }
        "add_secret_to_file" => {
            debug!("ADD_SECRET_TO_FILE");
            let params = rpc_params.ok_or(Error::RpcMissingParams)?;
            let req = from_value(params)?;
            let response = application::add_secret_to_file(state, req)
                .await
                .map_err(|_| Error::RpcFailJsonParams("add_secret_to_project".into()))?;
            to_value(response)?
        }
        "get_secrets_of_project" => {
            debug!("GET_SECRETS");
            let params = rpc_params.ok_or(Error::RpcMissingParams)?;
            let req = from_value(params)?;
            let response = application::get_secrets_of_project(state, req)
                .await
                .map_err(|_| Error::RpcFailJsonParams("get_secrets_of_project".into()))?;
            to_value(response)?
        }
        "get_secrets_of_file" => {
            debug!("GET_SECRETS");
            let params = rpc_params.ok_or(Error::RpcMissingParams)?;
            let req = from_value(params)?;
            let response = application::get_secrets_of_file(state, req)
                .await
                .map_err(|_| Error::RpcFailJsonParams("get_secrets_of_file".into()))?;
            to_value(response)?
        }
        "get_secret" => {
            debug!("GET_SECRET");
            let params = rpc_params.ok_or(Error::RpcMissingParams)?;
            let req = from_value(params)?;
            let response = application::get_secret(state, req)
                .await
                .map_err(|_| Error::RpcFailJsonParams("get_secret".into()))?;
            to_value(response)?
        }
        "update_secret" => {
            debug!("UPDATE_SECRET");
            let params = rpc_params.ok_or(Error::RpcMissingParams)?;
            let req = from_value(params)?;
            let response = application::update_secret(state, req)
                .await
                .map_err(|_| Error::RpcFailJsonParams("update_secret".into()))?;
            to_value(response)?
        }
        "update_secret_value" => {
            debug!("UPDATE_SECRET_VALUE");
            let params = rpc_params.ok_or(Error::RpcMissingParams)?;
            let req = from_value(params)?;
            let response = application::update_secret_value(state, req)
                .await
                .map_err(|_| Error::RpcFailJsonParams("update_secret_value".into()))?;
            to_value(response)?
        }
        // "delete_secret" => {
        //     debug!("DELETE_SECRET");
        //     let req = from_value(params)?;
        //     let response = application::delete_secret(state, req)
        //         .await
        //         .map_err(|_| Error::RpcFailJsonParams("delete_secret".into()))?;
        //     to_value(response)?
        // }

        // -- Fallback as Err.
        _ => return Err(Error::RpcMethodUnknown(rpc_method)),
    };

    let body_response = json!({
        "jsonrpc": "2.0",
        "method": rpc_method,
        "result": result_json,
        "id": rpc_id
    });

    Ok(Json(body_response))
}

// fn handle_rpc<T, F, Fut>(
//     method: &str,
//     params: Value,
//     f: F,
//     state: AppState,
// ) -> impl std::future::Future<Output = Result<Value>> + Send
// where
//     T: serde::de::DeserializeOwned,
//     F: FnOnce(AppState, T) -> Fut + Send,
//     Fut: std::future::Future<
//             Output = std::result::Result<impl serde::Serialize, impl std::fmt::Debug>,
//         > + Send,
// {
//     async move {
//         debug!("{}", method.to_uppercase());
//         let req: T = from_value(params)?;
//         let response = f(state, req)
//             .await
//             .map_err(|_| Error::RpcFailJsonParams(method.into()))?;
//         to_value(response).map_err(Error::from)
//     }
// }

#[derive(Debug)]
pub struct RpcInfo {
    pub id: Option<Value>,
    pub method: String,
}
