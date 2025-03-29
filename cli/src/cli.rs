use crate::{create_json_file, create_toml_file, load_app_config, AppConfig, BackendClient};
use clap::{Args, Parser, Subcommand};
use pilax_core::{
    domain::{FileExtension, FileValue},
    Result,
};

use crate::{create_env_file, Item};

#[derive(Parser)]
#[clap(author, version, about, long_about = None)]
pub struct Cli {
    #[clap(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Create a new project
    Create(CreateArgs),
    /// Information about the project
    Info,
    /// Initialize an existing project
    Init(InitArgs),
    /// List synced files
    List,
    /// Pull synced files
    Pull,
    /// Push synced files
    Push,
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
    // Config(ConfigArgs),
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct CreateArgs {
    #[arg(short, long)]
    pub project_name: String,
    #[arg(short, long, default_value = "http://localhost:3000")]
    pub server_url: String,
    // #[arg(short, long)]
    // pub description: Option<String>,
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct InitArgs {
    #[arg(short, long)]
    pub project_id: String,
    #[arg(short, long, default_value = "http://localhost:3000")]
    pub server_url: String,
    // #[arg(short, long)]
    // pub description: Option<String>,
}

// #[derive(Debug, Args)]
// #[command(args_conflicts_with_subcommands = true)]
// pub struct ConfigArgs {
//     #[command(subcommand)]
//     pub command: Option<ConfigCommands>,
// }

// #[derive(Debug, Subcommand)]
// pub enum FilesCommands {
//     List,
//     Add { file: Option<String> },
// }

pub async fn list_config_files() -> Result<()> {
    // TODO: Add option to specify the config file
    let Some(app_config) = load_app_config()? else {
        println!("No config file found. Run `pilax init` to create a new project");
        return Ok(());
    };
    let server_url = app_config.server_url;
    let project_id = app_config.project_id;

    let backend_client = BackendClient::new(server_url.into());

    let files = backend_client.get_files(project_id.as_str()).await?;
    if files.is_empty() {
        println!("No synced files found");
        return Ok(());
    }

    println!("Synced files:");
    for file in files {
        println!("  - {} at {}", file.name, file.path);
    }
    Ok(())
}

pub async fn push_files() -> Result<()> {
    let Some(app_config) = load_app_config()? else {
        println!("No config file found. Run `pilax init` to create a new project");
        return Ok(());
    };
    let server_url = app_config.server_url;
    let project_id = app_config.project_id;

    let backend_client = BackendClient::new(server_url.into());

    let files = backend_client.get_files(project_id.as_str()).await?;
    if files.is_empty() {
        println!("No synced files found");
        return Ok(());
    }

    println!("Files to push: {:?}", files);
    for file in files {
        println!("Push file from {}:", file.path);
        let file_extension = FileExtension::try_from_path(file.path.as_str())?;

        match file_extension {
            FileExtension::Env => {
                let items = crate::load_env_file(&file.path).await?;
                for item in items.iter() {
                    println!("Item: {:?}", item);
                    // backend_client.add_item(project_name.as_str(), file.name.as_str(), item).await?;
                }
            }
            FileExtension::Json => {
                println!("TODO: Pushing json file");
            }
            FileExtension::Toml => {
                println!("TODO: Pushing TOML file");
            }
        }
    }

    println!("Files pushed!");
    Ok(())
}

pub async fn pull_config_files() -> Result<()> {
    let Some(app_config) = load_app_config()? else {
        println!("No config file found. Run `pilax init` to create a new project");
        return Ok(());
    };
    let server_url = app_config.server_url;
    let project_id = app_config.project_id;

    let backend_client = BackendClient::new(server_url.into());

    let files = backend_client.get_files(project_id.as_str()).await?;
    if files.is_empty() {
        println!("No synced files found");
        return Ok(());
    }

    // println!("Files to create: {:?}", files);
    for file in files {
        println!("Create file at at {}", file.path);

        // Create folder if it doesn't exist
        let path = std::path::Path::new(&file.path);
        if let Some(parent) = path.parent() {
            if !parent.exists() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let value = file.value;
        match value {
            FileValue::Env(data) => {
                create_env_file(&data, &file.path).await?;
            }
            FileValue::Json(json) => {
                create_json_file(&json, &file.path).await?;
            }
            FileValue::Toml(toml) => {
                create_toml_file(&toml, &file.path).await?;
            }
        }
    }

    println!("Files created!");
    Ok(())
}

pub async fn add_item(item: Item) -> Result<()> {
    let alias = "dotenv";

    println!(
        "Added item '{}' = '{}' to file '{}'",
        item.key, item.value, ".env"
    );
    // TODO : Call the backend to add the item

    Ok(())
}

pub async fn add_config(config: Option<String>) -> Result<()> {
    println!("Adding config file...");

    Ok(())
}

pub async fn create_new_project(args: &CreateArgs) -> Result<()> {
    let Some(_app_config) = load_app_config()? else {
        println!("Project already initialized.");
        return Ok(());
    };

    println!("Creating project...");
    let server_url = &args.server_url;
    let backend_client = BackendClient::new(server_url.into());
    let project_name = &args.project_name;

    let project_id = backend_client.add_project(project_name).await?;
    println!("Project id: {:?}", project_id);

    // Save the app config
    let app_config = AppConfig::new(project_id.into(), server_url.into());
    app_config.save()?;

    Ok(())
}

pub async fn get_project_info() -> Result<()> {
    let Some(app_config) = load_app_config()? else {
        println!("No config file found. Run `pilax init` to initalize a project or create a new one with `pilax create`.");
        return Ok(());
    };
    let server_url = app_config.server_url;
    let project_id = app_config.project_id;

    println!("Config:");
    println!("  Project id: {:?}", project_id);
    println!("  Server url: {:?}", server_url);
    println!("");

    let backend_client = BackendClient::new(server_url.into());
    let project = backend_client.get_project(project_id.as_str()).await?;
    println!("Project:");
    println!("  Name: {:?}", project.name);
    println!("  Description: {:?}", project.description);
    println!("");

    Ok(())
}

pub async fn init_project(args: &InitArgs) -> Result<()> {
    if let Some(_app_config) = load_app_config()? {
        println!("Project already initialized.");
        return Ok(());
    };

    println!("Initializing project...");
    let server_url = &args.server_url;
    let backend_client = BackendClient::new(server_url.into());
    let project_id = &args.project_id;

    let project = backend_client.get_project(project_id).await?;
    let project_id = project.id;

    // Save the app config
    let app_config = AppConfig::new(project_id.into(), server_url.into());
    app_config.save()?;

    Ok(())
}
