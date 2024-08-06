use clap::Parser;
use cli::{Cli, Commands, ConfigCommands};
use mongodb::Client;
use oxconf_frontend::*;

#[tokio::main]
async fn main() -> Result<()> {
    // Connect to the database
    let client = Client::with_uri_str("mongodb://localhost:27017").await?;
    let db = client.database("oxconf");
    let collection = db.collection::<FileConfig>("config");

    let cli = Cli::parse();

    let backend_client = BackendClient::new("http://localhost:3000".into());

    match &cli.command {
        Commands::Init(args) => cli::create_or_init_project(&backend_client, args).await?,
        Commands::List => cli::list_config_files(&collection).await?,
        Commands::Pull => cli::pull_config_files(&collection).await?,
        Commands::Config(config) => match config.command.as_ref() {
            Some(ConfigCommands::List) => cli::list_config_files(&collection).await?,
            Some(ConfigCommands::Add { file }) => {
                cli::add_config(&collection, file.clone()).await?
            }
            None => {
                println!("No subcommand provided for config command");
            }
        },
        Commands::Add { file, key, value } => {
            cli::add_item(
                &collection,
                Item {
                    key: key.clone(),
                    value: value.clone(),
                    environment: vec!["dev".into()],
                    description: "".into(),
                },
            )
            .await?
        }
    }

    Ok(())
}
