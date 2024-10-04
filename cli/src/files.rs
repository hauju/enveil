
use std::fs::File;
use std::io::{BufRead, Write};
use pilax_core::Result;
use serde_json;
use toml;

use crate::Item;

pub async fn load_env_file(file_path: &str) -> Result<Vec<Item>> {
    let file = File::open(file_path)?;
    let reader = std::io::BufReader::new(file);
    let items: Vec<Item> = reader
        .lines()
        .filter_map(|line| line.ok())
        .filter_map(|line| {
            let parts: Vec<&str> = line.split('=').collect();
            if parts.len() == 2 {
                Some(Item {
                    key: parts[0].to_string(),
                    value: parts[1].to_string(),
                })
            } else {
                None
            }
        })
        .collect();
    println!("{:?}", items);
    Ok(items)
}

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