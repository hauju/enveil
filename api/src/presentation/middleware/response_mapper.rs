use std::sync::Arc;

use axum::response::Response;
use reqwest::Method;

use crate::presentation::rpc::RpcInfo;

pub async fn main_response_mapper(method: Method, response: Response) -> Response {
    // Audit log for all requests
    let rpc_info = response.extensions().get::<Arc<RpcInfo>>().map(Arc::as_ref);

    let status = response.status().as_u16();
    let method = method.as_str();

    // TODO: Audit log for all requests
    println!("{}, {} {:?}", status, method, rpc_info);
    println!();

    response
}
