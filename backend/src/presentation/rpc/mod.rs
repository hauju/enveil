use axum::{
    extract::State,
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use environments_rpc::create_environment;
use serde::Deserialize;
use serde_json::{from_value, json, to_value, Value};
use tracing::debug;

mod environments_rpc;
mod params;

use crate::{
    domain::AppState,
    presentation::{Error, Result},
};

#[derive(Deserialize)]
struct RpcRequest {
    id: Option<Value>,
    method: String,
    params: Option<Value>,
}

pub fn routes(state: AppState) -> Router {
    Router::new()
        .route("/rpc", post(rpc_handler))
        .with_state(state)
}

async fn rpc_handler(State(state): State<AppState>, Json(rpc_req): Json<RpcRequest>) -> Response {
    _rpc_handler(state, rpc_req).await.into_response()
}

async fn _rpc_handler(state: AppState, rpc_req: RpcRequest) -> Result<Json<Value>> {
    let RpcRequest {
        id: rpc_id,
        method: rpc_method,
        params: rpc_params,
    } = rpc_req;

    debug!("{:<12} - _rpc_handler - method: {rpc_method}", "HANDLER");

    let result_json: Value = match rpc_method.as_str() {
        // -- Environment RPC methods.
        "create_environment" => {
            let params = rpc_params.ok_or(Error::RpcMissingParams("create_environment".into()))?;
            let params = from_value(params)
                .map_err(|_| Error::RpcFailJsonParams("create_environment".into()))?;

            create_environment(state, params)
                .await
                .map(to_value)
                .unwrap()
                .unwrap()
        }

        // -- Fallback as Err.
        _ => return Err(Error::RpcMethodUnknown(rpc_method)),
    };

    let body_response = json!({
        "id": rpc_id,
        "result": result_json
    });

    Ok(Json(body_response))
}
