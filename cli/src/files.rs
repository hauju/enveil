
use std::fs::File;
use std::io::Write;
use pilax_core::Result;
use serde_json;
use toml;

use crate::Item;


pub async fn create_env_file(items: &Vec::<Item>, file_path: &str) -> Result<()> {

    let mut file = File::create(file_path)?;
    
    for item in items {
        let key = item.key.to_ascii_uppercase();
        writeln!(file, "{}={}", key, item.value)?;
    }
    Ok(())
}

pub async fn create_json_file(items: &Vec::<Item>, file_path: &str) -> Result<()> {
    let json_string = serde_json::to_string_pretty(&items).unwrap();
    let mut file = File::create(file_path)?;
    file.write_all(json_string.as_bytes())?;
    Ok(())
}

pub async fn create_toml_file(items: &Vec::<Item>, file_path: &str) -> Result<()> {
    let toml_string = toml::to_string(&items)?;
    let mut file = File::create(file_path)?;
    file.write_all(toml_string.as_bytes())?;
    Ok(())
}