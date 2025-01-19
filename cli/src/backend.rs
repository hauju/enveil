use pilax_backend::domain::File;

use pilax_core::{
    domain::{NewProject, Project},
    queries::{FileQuery, ProjectQuery},
    Result,
};

use crate::Item;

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

    pub async fn get_files(&self, project_name: &str) -> Result<Vec<File>> {
        let url = format!("{}/files", self.base_url);
        let query = ProjectQuery {
            project_name: project_name.to_string(),
        };
        let response = self.client.get(&url).query(&query).send().await?;

        let files = response.json::<Vec<File>>().await?;

        Ok(files)
    }

    pub async fn get_items(&self, project_name: &str, file_name: &str) -> Result<Vec<Item>> {
        let url = format!("{}/secrets", self.base_url);
        let query = FileQuery {
            project_name: project_name.to_string(),
            file_name: file_name.to_string(),
        };
        let response = self.client.get(&url).query(&query).send().await?;

        let items = response.json::<Vec<Item>>().await?;

        Ok(items)
    }

    // pub async fn add_item(&self, project_name: &str, file_name: &str, item: &Item) -> Result<()> {
    //     let url = format!("{}/secrets", self.base_url);
    //     let new_item = NewSecret {
    //         project_name: project_name.to_string(),
    //         file_name: file_name.to_string(),
    //         key: item.key.clone(),
    //         value: item.value.clone(),
    //         note: None,
    //     };
    //     let _ = self.client.post(&url).json(&new_item).send().await?;

    //     Ok(())
    // }

    // pub async fn add_secret(&self, new_secret: NewSecret) -> Result<()> {
    //     let url = format!("{}/secrets", self.base_url);
    //     let response = self.client.post(&url).json(&new_secret).send().await?;

    // }
}
