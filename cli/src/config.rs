// Module for loading configuration from a JSON file
use pilax_core::Result;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

const CONFIG_FILE: &str = "pilax.cfg.json";

#[derive(Serialize, Deserialize, Debug)]
pub struct AppConfig {
    /// The name of the project
    pub project_name: String,
    /// The server URL
    pub server_url: String,
}

impl AppConfig {
    pub fn new(project_name: String, server_url: String) -> Self {
        AppConfig {
            project_name,
            server_url,
        }
    }

    pub fn save(&self) -> Result<()> {
        let json = serde_json::to_string_pretty(&self)?;

        let mut file = File::create(CONFIG_FILE)?;
        file.write_all(json.as_bytes())?;

        Ok(())
    }
}

pub fn load_app_config() -> Result<AppConfig> {
    let config_path = Path::new(CONFIG_FILE);
    let config_str = fs::read_to_string(config_path)?;
    let config: AppConfig = serde_json::from_str(&config_str)?;
    Ok(config)
}

