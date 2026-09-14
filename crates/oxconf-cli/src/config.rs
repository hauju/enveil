//! Project configuration: `.oxconf.toml`, plus the token from the environment.
//!
//! The file is committed; it names a project and a default environment, which
//! are not secrets. The token is read from `OXCONF_TOKEN` and never written to
//! the file — a credential in a repository is the problem this tool exists to
//! solve.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

pub const FILE_NAME: &str = ".oxconf.toml";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectConfig {
    /// Base URL of the oxconf deployment.
    pub server: String,
    /// Project slug.
    pub project: String,
    /// Environment used when `--environment` is not given.
    pub environment: String,
}

impl ProjectConfig {
    /// Find `.oxconf.toml` in the current directory or any ancestor.
    ///
    /// Walking up matters for monorepos and for running a command from a
    /// subdirectory, which is where people actually are.
    pub fn find(start: &Path) -> Result<(ProjectConfig, PathBuf)> {
        for dir in start.ancestors() {
            let candidate = dir.join(FILE_NAME);
            if candidate.is_file() {
                let text = std::fs::read_to_string(&candidate)
                    .with_context(|| format!("reading {}", candidate.display()))?;
                let config: ProjectConfig = toml::from_str(&text)
                    .with_context(|| format!("parsing {}", candidate.display()))?;
                return Ok((config, candidate));
            }
        }
        bail!("No {FILE_NAME} found here or in any parent directory. Run `oxconf init` first.")
    }

    pub fn write(&self, path: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self)?;
        std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    }
}

/// The API token, from `OXCONF_TOKEN`.
pub fn token() -> Result<String> {
    match std::env::var("OXCONF_TOKEN") {
        Ok(token) if !token.trim().is_empty() => Ok(token.trim().to_string()),
        _ => bail!(
            "OXCONF_TOKEN is not set. Create a machine identity in the dashboard \
             and export its token, or use a personal API key."
        ),
    }
}
