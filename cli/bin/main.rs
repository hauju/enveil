use clap::Parser;
use pilax_cli::cli::{Cli, Commands};
use pilax_cli::*;
use pilax_core::Result;

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match &cli.command {
        Commands::Create(args) => cli::create_new_project(args).await?,
        Commands::Info => cli::get_project_info().await?,
        Commands::Init(args) => cli::init_project(args).await?,
        Commands::List => cli::list_config_files().await?,
        Commands::Pull => cli::pull_config_files().await?,
        // Commands::Config(config) => match config.command.as_ref() {
        //     Some(ConfigCommands::List) => cli::list_config_files().await?,
        //     Some(ConfigCommands::Add { file }) => {
        //         cli::add_config(&collection, file.clone()).await?
        //     }
        //     None => {
        //         println!("No subcommand provided for config command");
        //     }
        // },
        Commands::Push => cli::push_files().await?,
        Commands::Add { file, key, value } => {
            cli::add_item(Item {
                key: key.clone(),
                value: value.clone(),
                // environment: vec!["dev".into()],
                // description: "".into(),
            })
            .await?
        }
    }

    Ok(())
}
