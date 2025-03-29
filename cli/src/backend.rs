use pilax_core::{
    domain::{File, Project, ProjectId, ProjectToCreate, RpcRequest, RpcResponse},
    Result,
};
use serde_json::{to_value, Value};

pub struct BackendClient {
    client: reqwest::Client,
    base_url: String,
}

impl BackendClient {
    pub fn new(base_url: String) -> Self {
        BackendClient {
            client: reqwest::Client::new(),
            base_url,
        }
    }

    pub async fn send_request<T>(&self, method: &str, params: Option<Value>) -> Result<T>
    where
        T: serde::de::DeserializeOwned,
    {
        let url = format!("{}/rpc", self.base_url);
        let client = reqwest::Client::new();
        let request = RpcRequest {
            id: "1".to_string(),
            method: method.to_string(),
            params,
        };
        let response = client
            .post(url)
            .header("Content-Type", "application/json")
            .json(&request)
            .send()
            .await?;

        let rpc_response = response.json::<RpcResponse>().await?;
        let result = serde_json::from_value(rpc_response.result)?;
        Ok(result)
    }

    pub async fn add_project(&self, project_name: &str) -> Result<String> {
        let params = Some(to_value(ProjectToCreate {
            name: project_name.to_string(),
            description: None,
        })?);
        let result = self
            .send_request::<ProjectId>("create_project", params)
            .await?;

        Ok(result.project_id)
    }

    pub async fn get_projects(&self) -> Result<Vec<Project>> {
        let projects = self
            .send_request::<Vec<Project>>("get_projects", None)
            .await?;

        Ok(projects)
    }

    pub async fn get_project(&self, project_id: &str) -> Result<Project> {
        let params = Some(to_value(ProjectId {
            project_id: project_id.to_string(),
        })?);
        let project = self.send_request::<Project>("get_project", params).await?;

        Ok(project)
    }

    pub async fn get_files(&self, project_id: &str) -> Result<Vec<File>> {
        let params = Some(to_value(ProjectId {
            project_id: project_id.to_string(),
        })?);
        let files = self.send_request::<Vec<File>>("get_files", params).await?;

        Ok(files)
    }
}
