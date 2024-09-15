use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug)]
pub struct Item {
    pub key: String,
    pub value: String,
    // pub environment: Vec<String>,
    // pub description: String,
}