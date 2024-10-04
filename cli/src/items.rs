use serde::{Deserialize, Serialize};


#[derive(Serialize, Deserialize, Debug)]
pub struct Item {
    pub key: String,
    pub value: String,
    // pub environment: Vec<String>,
    // pub description: String,
}

#[cfg(test)]
mod tests {
    use fluent_assertions::*;

    use super::*;

    #[test]
    fn test_item() {
        let item = Item {
            key: "KEY".to_string(),
            value: "VALUE".to_string(),
        };
        item.key.should().be("KEY".to_string());
        item.value.should().be("VALUE".to_string());
    }
}