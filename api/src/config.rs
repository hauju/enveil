use crate::{Error, Result};
use std::{env, sync::OnceLock};

pub fn config() -> &'static Config {
    static INSTANCE: OnceLock<Config> = OnceLock::new();

    INSTANCE.get_or_init(|| {
        dotenvy::dotenv().unwrap();
        Config::load_from_env().expect("ERROR - Failed to load config from environment")
    })
}
pub struct Config {
    pub db_url: String,
}

impl Config {
    pub fn load_from_env() -> Result<Self> {
        Ok(Self {
            db_url: get_env("DB_URL")?,
        })
    }
}

fn get_env(key: &'static str) -> Result<String> {
    env::var(key).map_err(|_| Error::MissingConfigEnv(key))
}
