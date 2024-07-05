// Module for loading configuration from a JSON file
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;


#[derive(Serialize, Deserialize, Debug)]
pub struct AppConfig {
    pub files: Vec<String>,
    pub server_url: String,
}

pub fn load_app_config() -> Result<AppConfig, Box<dyn std::error::Error>> {
    let config_path = Path::new("config.json");
    let config_str = fs::read_to_string(config_path)?;
    let config: AppConfig = serde_json::from_str(&config_str)?;
    Ok(config)
}