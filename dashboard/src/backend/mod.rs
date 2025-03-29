mod environment;
mod files;
mod project;
mod secrets;

use dioxus::prelude::ServerFnError;
pub use environment::*;
pub use files::*;
use pilax_core::domain::{RpcRequest, RpcResponse};
pub use project::*;
pub use secrets::*;
use serde_json::Value;

const RPC_URL: &str = "http://localhost:3000/rpc";

pub async fn send_request<T>(method: &str, params: Option<Value>) -> Result<T, ServerFnError>
where
    T: serde::de::DeserializeOwned,
{
    tracing::info!("Building request...");
    let client = reqwest::Client::new();
    let request = RpcRequest {
        id: "1".to_string(),
        method: method.to_string(),
        params,
    };
    let response = client
        .post(RPC_URL)
        .header("Content-Type", "application/json")
        .json(&request)
        .send()
        .await?;

    let rpc_response = response.json::<RpcResponse>().await?;
    let result = serde_json::from_value(rpc_response.result)?;
    Ok(result)
}
