use crate::{
    create_json_file, create_toml_file, repo, BackendClient, FileConfig, FileExtension, Result,
};
use clap::{Args, Parser, Subcommand};
use mongodb::Collection;

use crate::{create_env_file, Item};

#[derive(Parser)]
#[clap(author, version, about, long_about = None)]
pub struct Cli {
    #[clap(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Initialize a new project
    Init(InitArgs),
    /// List synced files
    List,
    /// Pull synced files
    Pull,
    /// Add a key-value item to a specific file
    Add {
        /// The file to add the item to
        #[clap(short, long)]
        file: String,
        /// The key of the item
        #[clap(short, long)]
        key: String,
        /// The value of the item
        #[clap(short, long)]
        value: String,
    },
    Config(ConfigArgs),
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct InitArgs {
    #[arg(long)]
    pub project_name: String,
    #[arg(long)]
    pub description: Option<String>,
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub command: Option<ConfigCommands>,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommands {
    List,
    Add { file: Option<String> },
}

pub async fn list_config_files(collection: &Collection<FileConfig>) -> Result<()> {
    println!("Synced files:");
    let files = repo::get_config_files(collection).await?;
    for config in files {
        println!("- {} at {}", config.alias, config.path);
    }
    Ok(())
}

pub async fn pull_config_files(collection: &Collection<FileConfig>) -> Result<()> {
    let files = repo::get_config_files(collection).await?;
    println!("Files to create: {:?}", files);

    for file in files {
        println!("Create file at at {}:", file.path);
        let items = file.items;
        println!("Items: {:?}", items);

        match file.extension {
            FileExtension::Env => {
                create_env_file(&items, &file.path).await?;
            }
            FileExtension::Json => {
                create_json_file(&items, &file.path).await?;
            }
            FileExtension::Toml => {
                create_toml_file(&items, &file.path).await?;
            }
        }
    }

    println!("Files created!");
    Ok(())
}

pub async fn add_item(collection: &Collection<FileConfig>, item: Item) -> Result<()> {
    let alias = "dotenv";

    println!(
        "Added item '{}' = '{}' to file '{}'",
        item.key, item.value, ".env"
    );
    repo::add_item(collection, alias, item).await?;

    Ok(())
}

pub async fn add_config(collection: &Collection<FileConfig>, config: Option<String>) -> Result<()> {
    if let Some(config) = config {
        println!("Added config '{}'", config);
    }

    Ok(())
}

pub async fn create_or_init_project(backend_client: &BackendClient, args: &InitArgs) -> Result<()> {
    println!("Creating project...");

    let project_name = &args.project_name;
    backend_client.add_project(project_name).await?;

    println!("Project name: {:?}", project_name);

    Ok(())
}
