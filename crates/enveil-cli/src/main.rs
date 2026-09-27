//! enveil — fetch, publish and run with the secrets for a project environment.
//!
//! The command worth reaching for is `enveil run`: it puts the environment into
//! a child process and never writes it to disk. `pull` exists because some
//! tooling insists on a real `.env`, but a file is a copy that outlives the
//! process and gets committed by accident, which is the failure this product is
//! meant to remove.

mod client;
mod config;
mod dotenv;
mod login;

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

use crate::client::Client;
use crate::config::ProjectConfig;

#[derive(Parser)]
#[command(name = "enveil", version, about = "Secrets for a project environment")]
struct Cli {
    /// Environment slug, overriding the one in .enveil.toml.
    #[arg(short, long, global = true)]
    environment: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Write .enveil.toml for a project in this directory.
    Init {
        #[arg(long)]
        project: String,
        #[arg(long, default_value = "dev")]
        environment: String,
        #[arg(long, env = "ENVEIL_SERVER", default_value = "http://localhost:8080")]
        server: String,
        /// Create the project on the server if it does not exist yet.
        #[arg(long)]
        create: bool,
    },
    /// Sign in through the browser and keep the token in the OS keychain.
    Login {
        /// Server to sign in to; defaults to the one in .enveil.toml.
        #[arg(long, env = "ENVEIL_SERVER")]
        server: Option<String>,
    },
    /// Remove the token `login` stored for a server.
    Logout {
        #[arg(long, env = "ENVEIL_SERVER")]
        server: Option<String>,
    },
    /// List the projects this credential can reach.
    Projects,
    /// List the environments of the configured project.
    Environments,
    /// List secret keys in the environment. Values are not fetched.
    List,
    /// Print one secret value.
    Get { key: String },
    /// Create or replace one secret value.
    ///
    /// Leave out VALUE to type it at a hidden prompt or pipe it in on stdin,
    /// which keeps it out of shell history and the process list.
    Set { key: String, value: Option<String> },
    /// Delete a secret from the environment, with its history there.
    Delete { key: String },
    /// Show a secret's version history. Values are not fetched.
    History { key: String },
    /// Restore a previous version as the current value.
    ///
    /// The value is never printed: undoing a bad rotation does not require
    /// being shown the credential.
    Rollback { key: String, version: i32 },
    /// Write the environment to a .env file.
    Pull {
        /// Destination file.
        #[arg(long, default_value = ".env")]
        out: PathBuf,
        /// Overwrite the file if it already exists.
        #[arg(long)]
        force: bool,
    },
    /// Publish a .env file into the environment.
    Push {
        #[arg(long, default_value = ".env")]
        file: PathBuf,
        /// Report what would change without writing anything.
        #[arg(long)]
        dry_run: bool,
    },
    /// Push every .env file here into its environment.
    ///
    /// `.env` goes to the default environment and `.env.<name>` to the
    /// environment of that name (`production` → `prod`, `development` → `dev`,
    /// `stage` → `staging`). Example and template files are skipped, as is any
    /// file with no matching environment.
    Import {
        /// Report what would change without writing anything.
        #[arg(long)]
        dry_run: bool,
    },
    /// Run a command with the environment's secrets in its environment.
    ///
    /// Nothing is written to disk.
    Run {
        /// The command, after `--`.
        #[arg(trailing_var_arg = true, required = true)]
        argv: Vec<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // `init` is the one command that runs without an existing config.
    if let Command::Init {
        project,
        environment,
        server,
        create,
    } = &cli.command
    {
        let path = std::env::current_dir()?.join(config::FILE_NAME);
        if path.exists() {
            bail!("{} already exists", path.display());
        }
        let mut project = project.clone();
        if *create {
            let client = Client::new(server, config::token(server).await?)?;
            if client.projects().await?.iter().all(|p| p.slug != project) {
                project = client.create_project(&project).await?.slug;
                println!("Created project {project}.");
            }
        }
        ProjectConfig {
            server: server.clone(),
            project,
            environment: environment.clone(),
        }
        .write(&path)?;
        println!("Wrote {}", path.display());
        println!("Run `enveil login`, then `enveil list`.");
        println!(
            "In GitHub Actions, grant `permissions: id-token: write` instead and register a \
             trust policy — no stored token needed."
        );
        return Ok(());
    }

    if let Command::Login { server } | Command::Logout { server } = &cli.command {
        let server = match server {
            Some(server) => server.clone(),
            None => ProjectConfig::find(&std::env::current_dir()?)
                .map(|(config, _)| config.server)
                .context("pass --server, or run this inside a project with .enveil.toml")?,
        };
        if matches!(cli.command, Command::Login { .. }) {
            login::login(&server).await?;
        } else if login::logout(&server)? {
            println!("Signed out of {server}.");
        } else {
            println!("No stored token for {server}.");
        }
        return Ok(());
    }

    let (config, path) = ProjectConfig::find(&std::env::current_dir()?)?;
    let environment = cli
        .environment
        .clone()
        .unwrap_or_else(|| config.environment.clone());
    let client = Client::new(&config.server, config::token(&config.server).await?)?;
    let project = config.project.as_str();

    match cli.command {
        Command::Init { .. } | Command::Login { .. } | Command::Logout { .. } => {
            unreachable!("handled above")
        }

        Command::Projects => {
            for project in client.projects().await? {
                println!("{}\t{}", project.slug, project.name);
            }
        }

        Command::Environments => {
            for environment in client.environments(project).await? {
                println!("{}\t{}", environment.slug, environment.name);
            }
        }

        Command::List => {
            let secrets = client.secrets(project, &environment).await?;
            if secrets.is_empty() {
                println!("No secrets in {project}/{environment}.");
            }
            for secret in secrets {
                match secret.note {
                    Some(note) => println!("{}\t{note}", secret.key),
                    None => println!("{}", secret.key),
                }
            }
        }

        Command::Get { key } => {
            // Bare value with no trailing decoration, so `$(enveil get X)`
            // yields exactly the secret.
            print!("{}", client.get(project, &environment, &key).await?);
        }

        Command::Set { key, value } => {
            let value = match value {
                Some(value) => value,
                None => read_value(&key)?,
            };
            client.set(project, &environment, &key, &value).await?;
            println!("Wrote {key} to {project}/{environment}.");
        }

        Command::Delete { key } => {
            client.delete(project, &environment, &key).await?;
            println!("Deleted {key} from {project}/{environment}.");
        }

        Command::History { key } => {
            let versions = client.versions(project, &environment, &key).await?;
            for entry in versions {
                println!(
                    "v{}\t{}\t{} {}{}",
                    entry.version,
                    entry.created_at,
                    entry.actor_kind,
                    entry.actor_id,
                    if entry.is_current { "\t(current)" } else { "" }
                );
            }
        }

        Command::Rollback { key, version } => {
            let restored = client
                .rollback(project, &environment, &key, version)
                .await?;
            println!("Restored {key} in {project}/{environment} from v{version} as v{restored}.");
        }

        Command::Pull { out, force } => {
            if out.exists() && !force {
                bail!(
                    "{} already exists. Pass --force to overwrite it.",
                    out.display()
                );
            }
            let values = client.export(project, &environment).await?;
            let body = dotenv::render(&values);
            write_private(&out, &format!("{body}\n"))
                .with_context(|| format!("writing {}", out.display()))?;
            println!(
                "Wrote {} secret(s) from {project}/{environment} to {}.",
                values.len(),
                out.display()
            );
            warn_if_unignored(&out, &path);
        }

        Command::Push { file, dry_run } => {
            push_file(&client, project, &environment, &file, dry_run).await?;
        }

        Command::Import { dry_run } => {
            let known: Vec<String> = client
                .environments(project)
                .await?
                .into_iter()
                .map(|e| e.slug)
                .collect();
            let dir = path.parent().expect("config file has a directory");
            let mut names: Vec<String> = std::fs::read_dir(dir)?
                .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
                .filter(|name| name == ".env" || name.starts_with(".env."))
                .collect();
            names.sort();
            for name in names {
                match import_target(&name, &config.environment, &known) {
                    Some(target) => {
                        println!("== {name} -> {project}/{target}");
                        push_file(&client, project, &target, &dir.join(&name), dry_run).await?;
                    }
                    None => println!("== {name}: skipped, no matching environment"),
                }
            }
        }

        Command::Run { argv } => {
            let values = client.export(project, &environment).await?;
            let status = run_with(&argv, &values).await?;
            // Propagate the child's exit code so this is transparent in a
            // pipeline: `enveil run -- cargo test` must fail when the tests do.
            std::process::exit(status);
        }
    }

    Ok(())
}

/// Publish a .env file into one environment, writing only what differs.
async fn push_file(
    client: &Client,
    project: &str,
    environment: &str,
    file: &std::path::Path,
    dry_run: bool,
) -> Result<()> {
    let text =
        std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    let local = dotenv::parse(&text)?;
    let remote = client.export(project, environment).await?;

    let changes: Vec<_> = local
        .iter()
        .filter(|(key, value)| remote.get(*key) != Some(value))
        .collect();

    if changes.is_empty() {
        println!(
            "{project}/{environment} already matches {}.",
            file.display()
        );
        return Ok(());
    }

    for (key, _) in &changes {
        // Never the value: this output lands in CI logs.
        let verb = if remote.contains_key(*key) {
            "update"
        } else {
            "create"
        };
        println!("{verb} {key}");
    }

    if dry_run {
        println!("\n--dry-run: nothing was written.");
        return Ok(());
    }

    for (key, value) in &changes {
        client.set(project, environment, key, value).await?;
    }
    println!(
        "\nWrote {} secret(s) to {project}/{environment}.",
        changes.len()
    );

    // Keys held remotely but absent locally are left alone: a .env
    // trimmed for local development should not delete production keys.
    let missing: Vec<_> = remote.keys().filter(|k| !local.contains_key(*k)).collect();
    if !missing.is_empty() {
        println!(
            "\n{} key(s) exist in {environment} but not in {}: {}.",
            missing.len(),
            file.display(),
            missing
                .iter()
                .map(|k| k.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        println!("They were left untouched; use `enveil delete <KEY>` to remove one.");
    }
    Ok(())
}

/// The environment a `.env*` file belongs in, if any.
fn import_target(file_name: &str, default: &str, known: &[String]) -> Option<String> {
    let suffix = match file_name.strip_prefix(".env") {
        Some("") => return Some(default.to_string()),
        Some(rest) => rest.strip_prefix('.')?,
        None => return None,
    };
    if matches!(suffix, "example" | "sample" | "template" | "dist") {
        return None;
    }
    let slug = match suffix {
        "production" => "prod",
        "development" => "dev",
        "stage" => "staging",
        other => other,
    };
    known.iter().any(|k| k == slug).then(|| slug.to_string())
}

/// Replace this process with the command, so signals reach it directly, its
/// exit status (a signal included) is the one the caller sees, and killing
/// `enveil` cannot orphan a child that holds the secrets.
#[cfg(unix)]
async fn run_with(argv: &[String], values: &BTreeMap<String, String>) -> Result<i32> {
    use std::os::unix::process::CommandExt;
    let (program, args) = argv.split_first().expect("clap requires at least one");
    let error = std::process::Command::new(program)
        .args(args)
        .envs(values)
        .exec();
    Err(error).with_context(|| format!("running {program}"))
}

#[cfg(not(unix))]
async fn run_with(argv: &[String], values: &BTreeMap<String, String>) -> Result<i32> {
    let (program, args) = argv.split_first().expect("clap requires at least one");
    let mut command = tokio::process::Command::new(program);
    command.args(args);
    for (key, value) in values {
        command.env(key, value);
    }

    let status = command
        .status()
        .await
        .with_context(|| format!("running {program}"))?;

    Ok(status
        .code()
        .unwrap_or(if status.success() { 0 } else { 1 }))
}

/// Read a secret value from a hidden prompt, or from stdin when it is piped.
fn read_value(key: &str) -> Result<String> {
    use std::io::{IsTerminal, Read};
    if std::io::stdin().is_terminal() {
        return rpassword::prompt_password(format!("{key}: ")).context("reading the value");
    }
    let mut value = String::new();
    std::io::stdin().read_to_string(&mut value)?;
    // `echo value | enveil set KEY` adds a newline nobody meant to store.
    Ok(value.strip_suffix('\n').unwrap_or(&value).to_string())
}

/// Write a file only its owner can read. The mode is set when the file is
/// created, so the contents are never readable by others, even briefly.
#[cfg(unix)]
fn write_private(path: &std::path::Path, contents: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    // An existing file keeps its old mode through `open`; tighten it first.
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.write_all(contents.as_bytes())?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &std::path::Path, contents: &str) -> Result<()> {
    std::fs::write(path, contents)?;
    Ok(())
}

/// Say something if the file just written is not ignored by git.
///
/// Pulling secrets into a tracked file is the exact accident this tool exists
/// to prevent, and the moment to catch it is the moment it is created.
fn warn_if_unignored(written: &std::path::Path, config_path: &std::path::Path) {
    let Some(root) = config_path.parent() else {
        return;
    };
    // Ask git rather than reading .gitignore: it knows about patterns, nested
    // and global ignores. Exit 0 is ignored, 1 is not; anything else (not a
    // repository, no git) means there is nothing to commit it to.
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["check-ignore", "-q", "--"])
        .arg(written)
        .stderr(std::process::Stdio::null())
        .status();
    if matches!(status.map(|s| s.code()), Ok(Some(1))) {
        eprintln!(
            "warning: {} is not ignored by git. Add it to .gitignore before committing.",
            written.display()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{import_target, write_private};

    #[test]
    fn env_files_map_to_their_environments() {
        let known = ["dev", "staging", "prod"].map(String::from);
        let target = |name| import_target(name, "dev", &known);
        assert_eq!(target(".env").as_deref(), Some("dev"));
        assert_eq!(target(".env.production").as_deref(), Some("prod"));
        assert_eq!(target(".env.prod").as_deref(), Some("prod"));
        assert_eq!(target(".env.stage").as_deref(), Some("staging"));
        assert_eq!(target(".env.example"), None);
        assert_eq!(target(".env.local"), None);
        assert_eq!(target(".envrc"), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_pulled_file_is_private_even_if_it_existed() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("enveil-test-{}.env", std::process::id()));
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        write_private(&path, "A=1\n").unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "A=1\n");
        std::fs::remove_file(&path).unwrap();
    }
}
