use oxconf::domain::{NewProject, Project};

use crate::Result;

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

    pub async fn add_project(&self, project_name: &str) -> Result<()> {
        let url = format!("{}/projects", self.base_url);
        println!("url: {}", url);

        let body = NewProject {
            name: project_name.to_string(),
            description: None,
        };

        let response = self.client.post(&url).json(&body).send().await?;

        match response.status() {
            reqwest::StatusCode::CREATED => {
                println!("Project created successfully");
            }
            _ => {
                println!("Failed to create project");
            }
        }

        Ok(())
    }

    pub async fn get_projects(&self) -> Result<Vec<Project>> {
        let url = format!("{}/projects", self.base_url);
        let response = self.client.get(&url).send().await?;

        let projects = response.json::<Vec<Project>>().await?;

        Ok(projects)
    }

    // pub async fn get_secrets(&self) -> Result<Vec<Secret>> {
    //     let url = format!("{}/secrets", self.base_url);
    //     let response = self.client.get(&url).send().await?;

    // }

    // pub async fn add_secret(&self, new_secret: NewSecret) -> Result<()> {
    //     let url = format!("{}/secrets", self.base_url);
    //     let response = self.client.post(&url).json(&new_secret).send().await?;

    // }
}
