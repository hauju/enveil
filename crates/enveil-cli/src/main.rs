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
mod keychain;
mod kube;
mod login;
mod run;
mod setup;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use clap::{CommandFactory, Parser, Subcommand};
use zeroize::Zeroizing;

use crate::client::Client;
use crate::config::ProjectConfig;

/// Printed under `--help`, so a script knows what it can branch on.
const EXIT_CODES: &str = "\
Exit codes:
  0    success; `run` exits with the command's own status
  1    any other failure
  2    no credential, or the session expired: run `enveil login`
  3    refused: the credential lacks the scope for this
  4    read budget or rate limit exceeded: wait, do not retry in a loop
  5    project, environment or secret not found
  124  `run --for` time limit reached; the command and its process group were stopped
  127  `run` executable was not found";

#[derive(Parser)]
#[command(
    name = "enveil",
    version,
    about = "Secrets for a project environment",
    after_help = EXIT_CODES
)]
struct Cli {
    /// Environment slug, overriding the one in .enveil.toml.
    #[arg(short, long, global = true)]
    environment: Option<String>,

    /// Project slug, overriding the one in .enveil.toml.
    #[arg(short, long, global = true)]
    project: Option<String>,

    /// Server URL, overriding .enveil.toml and ENVEIL_SERVER.
    #[arg(long, global = true)]
    server: Option<String>,

    /// Print one JSON document instead of text (list, deleted, history,
    /// projects, environments, hosts, capabilities, whoami, doctor, diff). Values are never included.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Connect this directory, choose a project and optionally import .env files.
    Setup,
    /// Check the selected server, identity and environment without fetching values.
    Doctor,
    /// Compare key names across two environments without fetching values.
    Diff { from: String, to: String },
    /// Write .enveil.toml for a project in this directory.
    ///
    /// Takes the project from `--project`, the environment from
    /// `--environment` (default dev) and the server from `--server`, then
    /// ENVEIL_SERVER, then http://localhost:8080.
    Init {
        /// Create the project on the server if it does not exist yet.
        #[arg(long)]
        create: bool,
        /// Also add enveil rules for coding agents to AGENTS.md and CLAUDE.md.
        #[arg(long)]
        agents: bool,
    },
    /// Sign in through the browser and keep the token in the OS keychain.
    ///
    /// Signs in to `--server`, else the one in .enveil.toml, else
    /// ENVEIL_SERVER. With `--device`, prints a code to approve in a browser
    /// anywhere instead: for SSH sessions, servers and cloud agents.
    Login {
        /// Sign in without a local browser (OAuth device authorization).
        #[arg(long)]
        device: bool,
    },
    /// Remove the token `login` stored for a server.
    Logout,
    /// List the projects this credential can reach.
    Projects,
    /// Show who this credential is, its scopes, expiry and read limits.
    Whoami,
    /// List the environments of the configured project.
    Environments,
    /// List secret keys in the environment. Values are not fetched.
    List,
    /// Show proxy keys, allowed routes and approval requirements without fetching values.
    Capabilities,
    /// Print one secret value.
    Get { key: String },
    /// Create or replace one secret value.
    ///
    /// Leave out VALUE to type it at a hidden prompt or pipe it in on stdin,
    /// which keeps it out of shell history and the process list.
    Set {
        key: String,
        value: Option<String>,
        /// Also replace the proxy rules (comma-separated hosts or exact routes).
        #[arg(long, value_delimiter = ',')]
        hosts: Option<Vec<String>>,
        /// When the credential lapses: RFC 3339, or from now as 30d, 12w or 1y.
        /// The owners are emailed a week before and once it has passed.
        #[arg(long, value_parser = expiry_arg, conflicts_with = "no_expiry")]
        expires: Option<DateTime<Utc>>,
        /// Clear the expiry.
        #[arg(long)]
        no_expiry: bool,
    },
    /// Show or replace proxy rules. Quote exact routes, e.g. 'GET api.stripe.com/v1/balance'.
    ///
    /// A bare host allows all routes. With no rules, print the list. It lives on the server
    /// and applies in every environment of the project. Combine rules or --clear
    /// with --approval to save both settings atomically.
    Hosts {
        key: String,
        #[arg(value_name = "RULE")]
        hosts: Vec<String>,
        /// Remove the secret from proxy mode.
        #[arg(long, conflicts_with = "hosts")]
        clear: bool,
        /// Require a person's approval, in the web app, before the proxy
        /// injects it for a machine identity.
        #[arg(long, value_name = "on|off", value_parser = clap::builder::BoolishValueParser::new())]
        approval: Option<bool>,
        /// Replace injection slots (auth, header:NAME, header:*, path, query).
        #[arg(long, value_delimiter = ',')]
        inject: Option<Vec<String>>,
    },
    /// Make a key a link to a value in another project.
    ///
    /// Reading KEY in this environment then returns the source's current
    /// value, so a credential several apps use is stored and rotated once.
    /// `delete` removes the link and leaves the source alone. Admins and
    /// owners only, with a person's login.
    Link {
        key: String,
        /// The source, e.g. `shared`, `shared/prod` or `shared/prod:SMTP_PASS`.
        /// The environment and key default to this environment and KEY.
        #[arg(long, value_name = "PROJECT[/ENV][:KEY]", value_parser = link_source_arg)]
        from: LinkSource,
        /// If KEY holds its own value here, archive it and link in one step,
        /// so nothing reading the environment sees the key missing.
        #[arg(long)]
        replace: bool,
    },
    /// Delete a value (recoverable for 30 days via `undelete`) or remove a link.
    Delete { key: String },
    /// List recently deleted secrets in the environment. Values are not fetched.
    Deleted,
    /// Restore a recently deleted secret without seeing its value.
    Undelete { key: String },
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
    /// Write a .env.example listing the environment's keys with empty values.
    ///
    /// Only key names are fetched, so no value is disclosed or recorded.
    Example {
        /// Destination file.
        #[arg(long, default_value = ".env.example")]
        out: PathBuf,
        /// Overwrite the file if it already exists.
        #[arg(long)]
        force: bool,
        /// List the keys of every environment, not only this one.
        #[arg(long)]
        all: bool,
        /// Compare the file's keys with the stored ones instead of writing;
        /// exit non-zero if a stored key is missing from the file.
        #[arg(long, conflicts_with = "force")]
        check: bool,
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
    /// Nothing is written to disk. With --proxy, a secret that has allowed
    /// hosts reaches the command as a placeholder. The server injects values
    /// on HTTPS requests to those hosts. Other secrets are omitted.
    Run {
        /// Hand proxied secrets to the command as placeholders.
        #[arg(long)]
        proxy: bool,
        /// Pass only these secret keys to the command (comma-separated or repeated).
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
        /// Stop the command (and its process group on Unix) after a limit (e.g. 30s, 10m, 1h).
        #[arg(long = "for", value_name = "DURATION", value_parser = run::parse_duration)]
        timeout: Option<Duration>,
        /// The command, after `--`.
        #[arg(trailing_var_arg = true, required = true)]
        argv: Vec<String>,
    },
    /// Write the environment into a Kubernetes Secret, from inside a pod.
    ///
    /// Uses the pod's own service account and namespace. The Secret must
    /// already exist; afterwards it holds exactly the environment's keys, so
    /// keys the environment lacks are removed. An empty environment is refused,
    /// and nothing is written when nothing changed. Only key names are
    /// printed.
    K8sSync {
        /// Name of the Secret in the pod's namespace.
        #[arg(long)]
        secret: String,
        /// Deployment to roll once for each new version of the Secret.
        #[arg(long, value_name = "DEPLOYMENT")]
        restart: Option<String>,
        /// Report which keys would change, and whether the Deployment would
        /// roll, without writing either.
        #[arg(long)]
        dry_run: bool,
    },
    /// Mint or revoke a machine identity for an agent or a CI job.
    ///
    /// Needs a person's login; a machine identity is refused.
    Identity {
        #[command(subcommand)]
        command: IdentityCommand,
    },
    /// Print a shell completion script.
    Completions { shell: clap_complete::Shell },
    /// Print or install the agent skill for using enveil without seeing values.
    Skill {
        #[command(subcommand)]
        action: SkillAction,
    },
}

/// The agent skill, built in so an install matches this binary's version.
const SKILL: &str = include_str!("../../../skills/enveil/SKILL.md");

#[derive(Subcommand)]
enum SkillAction {
    /// Print SKILL.md.
    Show,
    /// Write SKILL.md where an agent looks for skills.
    #[command(group = clap::ArgGroup::new("agent").required(true))]
    Install {
        /// Claude Code: .claude/skills/enveil here, or under ~ with --global.
        #[arg(long, group = "agent")]
        claude: bool,
        /// Codex: .agents/skills/enveil here, or under ~ with --global.
        #[arg(long, group = "agent")]
        codex: bool,
        /// Hermes Agent: ~/.hermes/skills/enveil, always under ~.
        #[arg(long, group = "agent")]
        hermes: bool,
        /// Install under the home directory instead of this one.
        #[arg(long)]
        global: bool,
        /// Overwrite the file if it already exists.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum IdentityCommand {
    /// Mint an identity. Only the token goes to stdout, so
    /// `ENVEIL_TOKEN=$(enveil identity create …)` captures it.
    Create {
        #[arg(long)]
        name: String,
        /// `project` or `project:environment`. Repeat for more.
        #[arg(long = "scope", required = true)]
        scopes: Vec<String>,
        #[arg(long, value_parser = ["proxy", "read", "write"])]
        capability: String,
        /// When the token lapses: RFC 3339, or from now as 30d, 12w or 1y.
        #[arg(long, value_parser = expiry_arg)]
        expires: Option<DateTime<Utc>>,
        /// Read budget as <per_minute>/<per_hour>, e.g. 60/600.
        #[arg(long, value_parser = budget_arg)]
        budget: Option<(i32, i32)>,
    },
    /// Revoke an identity by id. Its token stops working at once.
    Revoke { id: String },
}

/// The enclosing `.enveil.toml`, if it applies by [`config::applicable`].
fn applicable_file(project: Option<&str>) -> Option<ProjectConfig> {
    let found = ProjectConfig::find(&std::env::current_dir().ok()?)
        .ok()
        .flatten()?
        .0;
    config::applicable(project, Some(&found)).cloned()
}

/// The server for a command that does not need a project, by
/// [`config::server`].
fn resolve_server(flag: Option<String>, file: Option<&ProjectConfig>) -> Result<config::Server> {
    config::server(flag, file, std::env::var("ENVEIL_SERVER").ok())
}

/// The exit code for a failure: see [`EXIT_CODES`].
fn failure_code(error: &anyhow::Error) -> i32 {
    for cause in error.chain() {
        if cause.is::<login::LoginNeeded>() {
            return 2;
        }
        if let Some(api) = cause.downcast_ref::<client::ApiError>() {
            return api.exit_code();
        }
    }
    1
}

/// Print `value` as the one JSON document on stdout.
fn print_json(value: &impl serde::Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// `hosts --json`.
#[derive(serde::Serialize)]
struct HostsJson<'a> {
    key: &'a str,
    proxy_hosts: &'a [String],
    proxy_approval: bool,
    proxy_slots: &'a [String],
}

#[tokio::main]
async fn main() {
    // The same report `fn main() -> Result<()>` prints, with a code that says
    // what kind of failure it was.
    if let Err(error) = dispatch().await {
        eprintln!("Error: {error:?}");
        let code = failure_code(&error);
        match code {
            3 => eprintln!("Check your identity and scope with `enveil whoami`."),
            4 => eprintln!("Wait for the limit to reset before retrying."),
            5 => eprintln!("Check the target with `enveil projects` and `enveil environments`."),
            _ => {}
        }
        std::process::exit(code);
    }
}

async fn dispatch() -> Result<()> {
    let cli = Cli::parse();

    if let Command::Completions { shell } = cli.command {
        // Generated into memory first: the generator panics on a failed write,
        // and `enveil completions fish | head` closes the pipe early.
        use std::io::Write;
        let mut script = Vec::new();
        clap_complete::generate(shell, &mut Cli::command(), "enveil", &mut script);
        let mut out = std::io::BufWriter::new(std::io::stdout());
        return match out.write_all(&script).and_then(|()| out.flush()) {
            Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => Err(e.into()),
            _ => Ok(()),
        };
    }

    if let Command::Skill { action } = cli.command {
        let SkillAction::Install {
            claude,
            codex,
            global,
            force,
            ..
        } = action
        else {
            use std::io::Write;
            let mut out = std::io::stdout();
            return match out.write_all(SKILL.as_bytes()).and_then(|()| out.flush()) {
                Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => Err(e.into()),
                _ => Ok(()),
            };
        };
        let (agent, global) = match (claude, codex) {
            (true, _) => (".claude", global),
            (_, true) => (".agents", global),
            _ => (".hermes", true),
        };
        let base = if global {
            etcetera::home_dir().context("finding the home directory")?
        } else {
            std::env::current_dir()?
        };
        let dir = base.join(agent).join("skills").join("enveil");
        let path = dir.join("SKILL.md");
        if path.exists() && !force {
            bail!(
                "{} already exists. Pass --force to overwrite it.",
                path.display()
            );
        }
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        std::fs::write(&path, SKILL).with_context(|| format!("writing {}", path.display()))?;
        println!("Wrote {}", path.display());
        return Ok(());
    }

    if let Command::Setup = cli.command {
        return setup::setup(cli.server, cli.project, cli.environment).await;
    }

    if let Command::Init { create, agents } = &cli.command {
        let path = std::env::current_dir()?.join(config::FILE_NAME);
        if path.exists() {
            bail!("{} already exists", path.display());
        }
        let Some(mut project) = cli.project.clone() else {
            bail!("Pass the project to create the file for: `enveil init --project <project>`.");
        };
        let named = cli
            .server
            .clone()
            .or_else(|| std::env::var("ENVEIL_SERVER").ok());
        if *create && named.is_none() {
            // It sends a credential, and the default may be any local program.
            bail!("Name the server to create the project on: pass --server or set ENVEIL_SERVER.");
        }
        let server = config::Server::named(named.as_deref().unwrap_or("http://localhost:8080"))?;
        if *create {
            let file = applicable_file(Some(&project));
            let file_org = file.as_ref().and_then(|c| c.org.as_deref());
            let client = Client::new(&server.url, config::token(&server, file_org).await?)?;
            if client.projects().await?.iter().all(|p| p.slug != project) {
                project = client.create_project(&project).await?.slug;
                println!("Created project {project}.");
            }
        }
        ProjectConfig {
            server: server.url.clone(),
            project,
            environment: cli.environment.clone().unwrap_or_else(|| "dev".to_string()),
            org: None,
        }
        .write(&path)?;
        println!("Wrote {}", path.display());
        if *agents {
            for name in ["AGENTS.md", "CLAUDE.md"] {
                let notes = path.with_file_name(name);
                if append_agent_notes(&notes)
                    .with_context(|| format!("writing {}", notes.display()))?
                {
                    println!("Added enveil rules to {name}");
                } else {
                    println!("{name} already has enveil rules");
                }
            }
        }
        let signed_in = std::env::var_os("ENVEIL_TOKEN").is_some()
            || login::stored_token(&server.url).ok().flatten().is_some();
        if signed_in {
            println!("Run `enveil list`.");
        } else {
            println!("Run `enveil login`, then `enveil list`.");
            println!(
                "In GitHub Actions, grant `permissions: id-token: write` instead and register a \
                 trust policy — no stored token needed."
            );
        }
        return Ok(());
    }

    if let Command::Login { .. } | Command::Logout = &cli.command {
        let file = applicable_file(cli.project.as_deref());
        let server = resolve_server(cli.server.clone(), file.as_ref())?.url;
        if let Command::Login { device } = cli.command {
            if device {
                login::login_device(&server).await?;
            } else {
                login::login(&server).await?;
            }
        } else if login::logout(&server).await? {
            println!("Signed out of {server}.");
        } else {
            println!("No stored token for {server}.");
        }
        return Ok(());
    }

    // `projects` and `whoami` need a server but no project, so they run anywhere.
    if let Command::Projects | Command::Whoami = cli.command {
        let file = applicable_file(cli.project.as_deref());
        let server = resolve_server(cli.server.clone(), file.as_ref())?;
        let file_org = file.as_ref().and_then(|c| c.org.as_deref());
        let client = Client::new(&server.url, config::token(&server, file_org).await?)?;
        if let Command::Whoami = cli.command {
            let whoami = client.whoami().await?;
            if cli.json {
                return print_json(&whoami);
            }
            print!("{}", render_whoami(&whoami));
            return Ok(());
        }
        let projects = client.projects().await?;
        if cli.json {
            return print_json(&projects);
        }
        for project in projects {
            println!("{}\t{}", project.slug, project.name);
        }
        return Ok(());
    }

    // Like `projects`, identities need a server but no project.
    if let Command::Identity { command } = &cli.command {
        let file = applicable_file(cli.project.as_deref());
        let server = resolve_server(cli.server.clone(), file.as_ref())?;
        let file_org = file.as_ref().and_then(|c| c.org.as_deref());
        let client = Client::new(&server.url, config::token(&server, file_org).await?)?;
        match command {
            IdentityCommand::Create {
                name,
                scopes,
                capability,
                expires,
                budget,
            } => {
                let scopes: Vec<(String, Option<String>)> = scopes
                    .iter()
                    .map(|scope| match scope.split_once(':') {
                        Some((project, environment)) => {
                            (project.to_string(), Some(environment.to_string()))
                        }
                        None => (scope.clone(), None),
                    })
                    .collect();
                let created = client
                    .create_identity(name, &scopes, capability, *expires, *budget)
                    .await?;
                // The token alone on stdout; everything else on stderr.
                println!("{}", created.token);
                eprintln!("Created identity {name} ({}).", created.id);
                for (project, environment) in &scopes {
                    let environment = environment.as_deref().unwrap_or("*");
                    eprintln!("  {capability} on {project}:{environment}");
                }
                match created.expires_at {
                    Some(at) => eprintln!("Expires {at}."),
                    None => eprintln!("Does not expire."),
                }
            }
            IdentityCommand::Revoke { id } => {
                client.revoke_identity(id).await?;
                eprintln!("Revoked identity {id}.");
            }
        }
        return Ok(());
    }

    let cwd = std::env::current_dir()?;
    let found = ProjectConfig::find(&cwd)?;
    let resolved = config::resolve(
        cli.server.clone(),
        cli.project.clone(),
        cli.environment.clone(),
        found.as_ref().map(|(config, _)| config),
        std::env::var("ENVEIL_SERVER").ok(),
    )?;
    // Without a file that applies, the current directory stands in for the file's.
    let path = found
        .as_ref()
        .filter(|(config, _)| config.project == resolved.project)
        .map_or_else(|| cwd.join(config::FILE_NAME), |(_, path)| path.clone());
    let environment = resolved.environment;
    let client = Client::new(
        &resolved.server.url,
        config::token(&resolved.server, resolved.org.as_deref()).await?,
    )?;
    let project = resolved.project.as_str();

    match cli.command {
        Command::Setup
        | Command::Init { .. }
        | Command::Login { .. }
        | Command::Logout
        | Command::Projects
        | Command::Identity { .. }
        | Command::Whoami
        | Command::Completions { .. }
        | Command::Skill { .. } => unreachable!("handled above"),

        Command::Doctor => {
            let identity = client.whoami().await?;
            let proxy = is_proxy_only(&identity, project, &environment);
            let (visible, proxied) = if proxy {
                // The proxy manifest only lists keys with rules.
                client.proxy_secrets(project, &environment).await.map(|keys| (keys.len(), keys.len()))
            } else {
                client.secrets(project, &environment).await.map(|keys| {
                    let proxied = keys.iter().filter(|s| !s.proxy_hosts.is_empty()).count();
                    (keys.len(), proxied)
                })
            }
            .with_context(|| format!("Cannot list {project}/{environment}. Run `enveil doctor` with the intended -p and -e flags."))?;
            let server = reqwest::Url::parse(&resolved.server.url)?
                .origin()
                .ascii_serialization();
            if cli.json {
                return print_json(&serde_json::json!({
                    "server": server, "project": project, "environment": environment,
                    "identity": identity, "proxy_only": proxy, "visible_keys": visible,
                    "proxy_keys": proxied,
                }));
            }
            println!("Server: {server}\nTarget: {project}/{environment}");
            print!("{}", render_whoami(&identity));
            if proxy {
                println!(
                    "Proxy only: {proxied} keys available. Use `enveil run --proxy -- <command>`."
                );
            } else {
                println!("{visible} keys visible, {proxied} available through the proxy.");
            }
            if proxied == 0 {
                println!(
                    "To use proxy mode, ask an admin to configure allowed hosts in key settings."
                );
            }
        }
        Command::Diff { from, to } => {
            let left = client
                .secrets(project, &from)
                .await?
                .into_iter()
                .map(|s| s.key)
                .collect::<BTreeSet<_>>();
            let right = client
                .secrets(project, &to)
                .await?
                .into_iter()
                .map(|s| s.key)
                .collect::<BTreeSet<_>>();
            let removed: Vec<_> = left.difference(&right).collect();
            let added: Vec<_> = right.difference(&left).collect();
            if cli.json {
                return print_json(&serde_json::json!({
                    "project": project, "from": from, "to": to, "only_in_from": removed, "only_in_to": added,
                }));
            }
            println!("{project}: {from} → {to} (key names only)");
            if left == right {
                println!("Same key names.");
            }
            for key in removed {
                println!("- {key}");
            }
            for key in added {
                println!("+ {key}");
            }
        }

        Command::Environments => {
            let environments = client.environments(project).await?;
            if cli.json {
                return print_json(&environments);
            }
            for environment in &environments {
                println!("{}", render_environment(environment));
            }
        }

        Command::Capabilities => {
            let entries = client.proxy_secrets(project, &environment).await?;
            if cli.json {
                return print_json(&entries);
            }
            if entries.is_empty() {
                println!("No proxied secrets in {project}/{environment}.");
            }
            for entry in entries {
                let approval = match entry.proxy_approval {
                    Some(true) => " (machine approval required)",
                    Some(false) => "",
                    None => " (approval unknown)",
                };
                let rules = entry.proxy_rules.as_ref().unwrap_or(&entry.proxy_hosts);
                let inject = match &entry.proxy_slots {
                    Some(slots) if slots != &enveil_core::proxy::DEFAULT_SLOTS => {
                        format!(" (inject: {})", slots.join(","))
                    }
                    _ => String::new(),
                };
                println!("{}  → {}{approval}{inject}", entry.key, rules.join(", "));
            }
        }

        Command::List => {
            let secrets = client.secrets(project, &environment).await?;
            if cli.json {
                return print_json(&secrets);
            }
            if secrets.is_empty() {
                println!("No secrets in {project}/{environment}.");
            }
            for secret in secrets {
                let mut line = secret.key;
                if let Some(source) = secret.link {
                    line.push_str(&format!("  ⇠ linked to {source}"));
                }
                if !secret.proxy_hosts.is_empty() {
                    line.push_str(&format!("  → {}", secret.proxy_hosts.join(", ")));
                    if secret.proxy_approval {
                        line.push_str(" (approval)");
                    }
                    if secret.proxy_slots != enveil_core::proxy::DEFAULT_SLOTS {
                        line.push_str(&format!(" (inject: {})", secret.proxy_slots.join(",")));
                    }
                }
                if let Some(note) = secret.note {
                    line.push_str(&format!("\t{note}"));
                }
                if let Some(at) = secret.expires_at {
                    let state = if at <= Utc::now() {
                        "expired"
                    } else {
                        "expires"
                    };
                    line.push_str(&format!("\t{state} {}", at.format("%Y-%m-%d")));
                }
                println!("{line}");
            }
        }

        Command::Get { key } => {
            // Bare value with no trailing decoration, so `$(enveil get X)`
            // yields exactly the secret.
            let value = Zeroizing::new(client.get(project, &environment, &key).await?);
            print!("{}", value.as_str());
        }

        Command::Set {
            key,
            value,
            hosts,
            expires,
            no_expiry,
        } => {
            let hosts = hosts
                .as_deref()
                .map(enveil_core::proxy::validate_policy)
                .transpose()?;
            let value = match value {
                Some(value) => Zeroizing::new(value),
                None => read_value(&key)?,
            };
            let expires_at = if no_expiry {
                Some(None)
            } else {
                expires.map(Some)
            };
            client
                .set(
                    project,
                    &environment,
                    &key,
                    &value,
                    expires_at,
                    hosts.as_deref(),
                )
                .await?;
            println!("Wrote {key} to {project}/{environment}.");
            match expires_at {
                Some(Some(at)) => println!("{key} expires {}.", at.format("%Y-%m-%d %H:%M UTC")),
                Some(None) => println!("{key} no longer expires."),
                None => {}
            }
            if let Some(hosts) = hosts {
                println!("{key} is proxied to {}.", hosts.join(", "));
            }
        }

        Command::Hosts {
            key,
            hosts,
            clear,
            approval,
            inject,
        } => {
            let rules = (clear || !hosts.is_empty())
                .then(|| enveil_core::proxy::validate_policy(&hosts))
                .transpose()?;
            let slots = inject
                .as_deref()
                .map(enveil_core::proxy::validate_slots)
                .transpose()?;
            let changing = rules.is_some() || slots.is_some() || approval.is_some();
            // Look the key up before writing, so a typo cannot change the
            // hosts of nothing and then report a failure.
            let stored = client
                .secrets(project, &environment)
                .await?
                .into_iter()
                .find(|s| s.key == key)
                .with_context(|| format!("{key} has no value in {project}/{environment}"))?;
            if changing && let Some(source) = &stored.link {
                bail!("{key} is linked to {source}. Change proxy settings at the source.");
            }
            client
                .set_proxy_settings(project, &key, rules.as_deref(), slots.as_deref(), approval)
                .await?;
            let slots = slots.unwrap_or(stored.proxy_slots);
            let current = rules.unwrap_or(stored.proxy_hosts);
            let approval = approval.unwrap_or(stored.proxy_approval);
            if cli.json {
                return print_json(&HostsJson {
                    key: &key,
                    proxy_hosts: &current,
                    proxy_approval: approval,
                    proxy_slots: &slots,
                });
            }
            if current.is_empty() {
                println!("{key} is omitted from proxy mode.");
            } else if approval {
                println!("{key}  → {} (approval)", current.join(", "));
            } else {
                println!("{key}  → {}", current.join(", "));
            }
            println!("Injection slots: {}", slots.join(", "));
        }

        Command::Link { key, from, replace } => {
            client
                .link(
                    project,
                    &environment,
                    &key,
                    &from.project,
                    from.environment.as_deref(),
                    from.key.as_deref(),
                    replace,
                )
                .await?;
            println!(
                "Linked {key} in {project}/{environment} to {}/{}:{}.",
                from.project,
                from.environment.as_deref().unwrap_or(&environment),
                from.key.as_deref().unwrap_or(&key)
            );
        }

        Command::Delete { key } => match client.delete(project, &environment, &key).await? {
            Some(days) => println!(
                "Deleted {key} from {project}/{environment} (recoverable for {days} days via `enveil undelete {key}`)."
            ),
            None => println!("Deleted {key} from {project}/{environment}."),
        },

        Command::Deleted => {
            let deleted = client.deleted(project, &environment).await?;
            if cli.json {
                return print_json(&deleted);
            }
            if deleted.is_empty() {
                println!("No recently deleted secrets in {project}/{environment}.");
            }
            let now = Utc::now();
            for entry in deleted {
                let days = (entry.purge_at - now).num_days().max(0);
                println!(
                    "{}\tv{}\tdeleted {}\t{}d left",
                    entry.key,
                    entry.version,
                    entry.deleted_at.format("%Y-%m-%d"),
                    days
                );
            }
        }

        Command::Undelete { key } => {
            let version = client.undelete(project, &environment, &key).await?;
            println!("Restored {key} in {project}/{environment} (v{version}).");
        }

        Command::History { key } => {
            let versions = client.versions(project, &environment, &key).await?;
            if cli.json {
                return print_json(&versions);
            }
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

        Command::K8sSync {
            secret,
            restart,
            dry_run,
        } => {
            let kube = kube::Kube::in_cluster()?;
            let values = client.export(project, &environment).await?;
            let report = kube::sync(&kube, &secret, &values, restart.as_deref(), dry_run).await?;
            let target = format!("{}/{secret}", kube.namespace());
            let past = |done: &str, planned: &str| {
                if dry_run {
                    format!("would {planned}")
                } else {
                    done.to_string()
                }
            };
            for (label, keys) in [
                (past("added", "add"), &report.added),
                (past("changed", "change"), &report.changed),
                (past("removed", "remove"), &report.removed),
            ] {
                for key in keys {
                    println!("{label} {key}");
                }
            }
            if report.unchanged() {
                println!("{target} already matches {project}/{environment}.");
            } else {
                println!(
                    "{} {target} from {project}/{environment}: {} key(s).",
                    past("Wrote", "Would write"),
                    values.len()
                );
            }
            if let (Some(deployment), true) = (&restart, report.restarted) {
                println!(
                    "{} deployment/{deployment}.",
                    past("Restarted", "Would restart")
                );
            }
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

        Command::Example {
            out,
            force,
            all,
            check,
        } => {
            if out.exists() && !force && !check {
                bail!(
                    "{} already exists. Pass --force to overwrite it.",
                    out.display()
                );
            }
            let environments = if all {
                client
                    .environments(project)
                    .await?
                    .into_iter()
                    .map(|e| e.slug)
                    .collect()
            } else {
                vec![environment.clone()]
            };
            let mut keys = Vec::new();
            let mut read = Vec::new();
            for environment in environments {
                match client.secrets(project, &environment).await {
                    Ok(secrets) => keys.extend(secrets.into_iter().map(|s| s.key)),
                    // A credential scoped to some environments still sees
                    // them all listed; `--all` means every one it can read.
                    Err(error) if all => {
                        eprintln!("warning: skipped {environment}: {error}");
                        continue;
                    }
                    Err(error) => return Err(error),
                }
                read.push(environment);
            }
            if read.is_empty() {
                bail!("No environment of {project} could be read.");
            }
            if check {
                let text = std::fs::read_to_string(&out)
                    .with_context(|| format!("reading {}", out.display()))?;
                let listed: BTreeSet<String> = dotenv::parse(&text)?.into_keys().collect();
                let stored: BTreeSet<String> = keys.into_iter().collect();
                for key in stored.difference(&listed) {
                    println!("+ {key}\tstored, missing from {}", out.display());
                }
                // A listed key that is not stored is usually optional, with a
                // default in the code, so it warns; an undocumented stored key
                // is the gap a newcomer falls into, so it fails.
                for key in listed.difference(&stored) {
                    eprintln!(
                        "warning: {key} is in {} but not stored in {}",
                        out.display(),
                        read.join(",")
                    );
                }
                if !stored.is_subset(&listed) {
                    bail!("{} is missing stored keys", out.display());
                }
                println!("{} matches {project}/{}.", out.display(), read.join(","));
                return Ok(());
            }
            let body = render_example(keys);
            std::fs::write(&out, &body).with_context(|| format!("writing {}", out.display()))?;
            println!(
                "Wrote {} key(s) from {project}/{} to {}.",
                body.lines().count(),
                read.join(","),
                out.display()
            );
        }

        Command::Push { file, dry_run } => {
            push_file(
                &client,
                project,
                &environment,
                &file,
                if dry_run {
                    Publish::Preview
                } else {
                    Publish::Apply
                },
            )
            .await?;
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
                match import_target(&name, &environment, &known) {
                    Some(target) => {
                        println!("== {name} -> {project}/{target}");
                        push_file(
                            &client,
                            project,
                            &target,
                            &dir.join(&name),
                            if dry_run {
                                Publish::Preview
                            } else {
                                Publish::Apply
                            },
                        )
                        .await?;
                    }
                    None if is_template(&name) => println!("== {name}: skipped, a template"),
                    None => println!("== {name}: skipped, no matching environment"),
                }
            }
        }

        Command::Run {
            proxy: true,
            only,
            timeout,
            argv,
        } => {
            let status = run_proxied(&client, project, &environment, &argv, &only, timeout).await?;
            std::process::exit(status);
        }

        Command::Run {
            proxy: false,
            only,
            timeout,
            argv,
        } => {
            let (values, unselected) = if only.is_empty() {
                let values = match client.export(project, &environment).await {
                    Ok(values) => values,
                    Err(error) if proxy_only(&client, &error, project, &environment).await => {
                        eprintln!(
                            "enveil: this identity may only use {project}/{environment} through the proxy; running with --proxy"
                        );
                        let status =
                            run_proxied(&client, project, &environment, &argv, &only, timeout)
                                .await?;
                        std::process::exit(status);
                    }
                    Err(error) => return Err(error),
                };
                let values: BTreeMap<String, Zeroizing<String>> = values
                    .into_iter()
                    .map(|(k, v)| (k, Zeroizing::new(v)))
                    .collect();
                (values, Vec::new())
            } else {
                // Validate selection against key metadata first (no values
                // disclosed or charged), then fetch only the requested keys so
                // `--only` never reads or meters the rest of the environment.
                let listed = match client.secrets(project, &environment).await {
                    Ok(secrets) => secrets,
                    Err(error) if proxy_only(&client, &error, project, &environment).await => {
                        eprintln!(
                            "enveil: this identity may only use {project}/{environment} through the proxy; running with --proxy"
                        );
                        let status =
                            run_proxied(&client, project, &environment, &argv, &only, timeout)
                                .await?;
                        std::process::exit(status);
                    }
                    Err(error) => return Err(error),
                };
                let all_keys: BTreeMap<String, ()> =
                    listed.into_iter().map(|s| (s.key, ())).collect();
                let selected =
                    run::filter_keys(all_keys.clone(), &only, &format!("{project}/{environment}"))?;
                let unselected: Vec<String> = all_keys
                    .into_keys()
                    .filter(|k| !selected.contains_key(k))
                    .collect();
                let mut values = BTreeMap::new();
                for key in selected.into_keys() {
                    let value = Zeroizing::new(client.get(project, &environment, &key).await?);
                    values.insert(key, value);
                }
                (values, unselected)
            };
            let status = run_with(&argv, values, &unselected, timeout).await?;
            // Propagate the child's exit code so this is transparent in a
            // pipeline: `enveil run -- cargo test` must fail when the tests do.
            std::process::exit(status);
        }
    }

    Ok(())
}

enum Publish {
    Preview,
    Ask,
    Apply,
}

/// Publish a .env file into one environment, writing only what differs.
async fn push_file(
    client: &Client,
    project: &str,
    environment: &str,
    file: &std::path::Path,
    mode: Publish,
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

    // All of them, before any is applied.
    for (key, _) in &changes {
        enveil_core::secret::validate_new_key(key)
            .with_context(|| format!("{}: nothing was written", file.display()))?;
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

    if matches!(mode, Publish::Preview) {
        println!("\n--dry-run: nothing was written.");
        return Ok(());
    }
    if matches!(mode, Publish::Ask)
        && !setup::confirm(&format!(
            "Apply {} change(s) to {project}/{environment}?",
            changes.len()
        ))?
    {
        return Ok(());
    }

    for (key, value) in &changes {
        client
            .set(project, environment, key, value, None, None)
            .await?;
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
    if is_template(file_name) {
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

/// Whether a `.env*` file is an example or template rather than real values.
fn is_template(file_name: &str) -> bool {
    file_name
        .strip_prefix(".env.")
        .is_some_and(|suffix| matches!(suffix, "example" | "sample" | "template" | "dist"))
}

/// Whether the child must not get this key, and say so. Servers before 0.6.1
/// stored such names.
fn withheld(key: &str) -> bool {
    let withheld = enveil_core::secret::runs_code(key);
    if withheld {
        eprintln!(
            "enveil: {key} is not passed on: it can make programs load other code. Set it on the \
             command itself if it is needed."
        );
    }
    withheld
}

/// Run the command with `values` in its environment.
///
/// Without `--for` on Unix, replaces this process via `exec` so signals and
/// TTY job control reach the child directly. With `--for` (or on non-Unix),
/// runs the command supervised in its own process group, drops `values` from
/// memory right after `spawn()`, and tears down the group on exit or timeout.
async fn run_with(
    argv: &[String],
    values: BTreeMap<String, Zeroizing<String>>,
    remove_keys: &[String],
    timeout: Option<Duration>,
) -> Result<i32> {
    let (program, args) = argv.split_first().expect("clap requires at least one");
    let mut command = std::process::Command::new(program);
    command.args(args);
    for key in remove_keys {
        command.env_remove(key);
    }
    for (key, value) in &values {
        if withheld(key) {
            continue;
        }
        command.env(key, value.as_str());
    }
    // Removed after applying secrets so even a stored key named `ENVEIL_TOKEN`
    // cannot reach the child and let it fetch more secrets.
    command.env_remove("ENVEIL_TOKEN");
    #[cfg(unix)]
    if timeout.is_none() {
        use std::os::unix::process::CommandExt;
        let error = command.exec();
        drop(values);
        if error.kind() == std::io::ErrorKind::NotFound {
            eprintln!("enveil run: {program:?}: no such executable");
            return Ok(127);
        }
        return Err(error).with_context(|| format!("running {program}"));
    }

    run::run_supervised(command, program.clone(), timeout, move || drop(values)).await
}

/// Whether a refused export means an `ENVEIL_TOKEN` identity holds only proxy
/// access to the environment, so `run` can switch to `--proxy` on its own.
///
/// The server answers a missing scope and a proxy-only one with the same 401,
/// so `whoami` decides. It is asked only after a refusal, which keeps the
/// ordinary `run` to one request.
async fn proxy_only(
    client: &Client,
    error: &anyhow::Error,
    project: &str,
    environment: &str,
) -> bool {
    let refused = error
        .downcast_ref::<client::ApiError>()
        .is_some_and(|e| e.exit_code() == 3);
    // As `config::token` reads it: the credential in use is ENVEIL_TOKEN.
    let from_env = std::env::var("ENVEIL_TOKEN").is_ok_and(|t| !t.trim().is_empty());
    if !refused || !from_env {
        return false;
    }
    client
        .whoami()
        .await
        .is_ok_and(|whoami| is_proxy_only(&whoami, project, environment))
}

/// The strongest matching grant determines whether the identity is proxy-only.
fn is_proxy_only(whoami: &client::Whoami, project: &str, environment: &str) -> bool {
    whoami
        .scopes
        .iter()
        .flatten()
        .filter(|s| {
            s.project == project
                && s.environment
                    .as_deref()
                    .is_none_or(|env| env == environment)
        })
        .map(|s| s.capability)
        .max()
        == Some(enveil_core::identity::Capability::Proxy)
}

/// `run --proxy`: only placeholders reach this process; the server holds values.
async fn run_proxied(
    client: &Client,
    project: &str,
    environment: &str,
    argv: &[String],
    only: &[String],
    timeout: Option<Duration>,
) -> Result<i32> {
    let all_secrets = client.proxy_secrets(project, environment).await?;
    let (mut secrets, unselected, mut allowed_keys) = if only.is_empty() {
        (all_secrets, Vec::new(), None)
    } else {
        let by_key: BTreeMap<String, client::ProxySecret> = all_secrets
            .into_iter()
            .map(|s| (s.key.clone(), s))
            .collect();
        let all_keys: Vec<String> = by_key.keys().cloned().collect();
        let selected = run::filter_keys(
            by_key,
            only,
            &format!("proxied secrets of {project}/{environment}"),
        ).context("Check the key name and its allowed hosts in key settings. Proxy mode skips keys without allowed hosts.")?;
        let unselected: Vec<String> = all_keys
            .into_iter()
            .filter(|k| !selected.contains_key(k))
            .collect();
        let allowed: Vec<String> = selected.keys().cloned().collect();
        (selected.into_values().collect(), unselected, Some(allowed))
    };
    let found = secrets.len();
    secrets.retain(|entry| !withheld(&entry.key));
    if secrets.len() < found {
        allowed_keys = Some(secrets.iter().map(|entry| entry.key.clone()).collect());
    }
    // The relay asks the client for a token per request, renewing as `send`
    // does, so a child that outlives the access token keeps working.
    let remote = client.remote_proxy(project, environment, allowed_keys)?;
    let mut env = BTreeMap::new();
    let mut hosts = std::collections::HashSet::new();
    for entry in secrets {
        let placeholder = enveil_proxy::relay::placeholder(&entry.key, &remote.nonce);
        eprintln!(
            "enveil: {} is proxied on the server to {}",
            entry.key,
            entry
                .proxy_rules
                .as_ref()
                .unwrap_or(&entry.proxy_hosts)
                .join(", ")
        );
        hosts.extend(entry.proxy_hosts);
        env.insert(entry.key, placeholder);
    }
    if env.is_empty() {
        bail!(
            "No proxied secrets in {project}/{environment}; configure allowed hosts with `enveil hosts KEY HOST...`"
        );
    }
    eprintln!("enveil: proxy mode supplies only secrets with allowed hosts");

    use etcetera::BaseStrategy;
    let dir = etcetera::choose_base_strategy()
        .context("finding the config directory")?
        .config_dir()
        .join("enveil")
        .join("proxy-ca");
    let ca = enveil_proxy::Ca::load_or_create(&dir)
        .with_context(|| format!("loading the proxy CA from {}", dir.display()))?;
    let bundle = dir.join("bundle.pem");
    ca.write_bundle(&bundle)
        .with_context(|| format!("writing {}", bundle.display()))?;

    let (addr, proxy) = enveil_proxy::Proxy::bind_remote(std::sync::Arc::new(ca), remote, hosts)
        .await
        .context("starting the proxy adapter")?;

    let (program, args) = argv.split_first().expect("clap requires at least one");
    let proxy_url = format!("http://{addr}");
    let mut command = std::process::Command::new(program);
    command.args(args);
    for key in &unselected {
        command.env_remove(key);
    }
    command.envs(&env).env_remove("ENVEIL_TOKEN");
    for name in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
        command.env(name, &proxy_url);
    }
    // Extend rather than replace: a `NO_PROXY` the person already set, say for
    // a service on the LAN, keeps working.
    let mut no_proxy = String::from("localhost,127.0.0.1,::1");
    if let Some(existing) = ["NO_PROXY", "no_proxy"]
        .iter()
        .find_map(|name| std::env::var(name).ok())
        .filter(|value| !value.trim().is_empty())
    {
        no_proxy.push(',');
        no_proxy.push_str(existing.trim());
    }
    for name in ["NO_PROXY", "no_proxy"] {
        command.env(name, &no_proxy);
    }
    command.env("NODE_USE_ENV_PROXY", "1");
    // Every common way a runtime is told which CAs to trust. The bundle holds
    // the public roots too, since some of these replace the system store.
    for name in [
        "SSL_CERT_FILE",
        "NODE_EXTRA_CA_CERTS",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "GIT_SSL_CAINFO",
        "DENO_CERT",
    ] {
        command.env(name, &bundle);
    }

    let result = run::run_supervised(command, program.clone(), timeout, || {}).await;
    proxy.abort();
    result
}

/// One `KEY=` line per distinct key, sorted, so the file diffs cleanly.
fn render_example(keys: impl IntoIterator<Item = String>) -> String {
    let keys: std::collections::BTreeSet<String> = keys.into_iter().collect();
    keys.iter().map(|key| format!("{key}=\n")).collect()
}

/// What `init --agents` adds to AGENTS.md and CLAUDE.md.
const AGENT_NOTES: &str = "\
<!-- enveil -->
For proxied keys, use `enveil run --proxy -- <cmd>`. Keep proxy restrictions in place.
Never `cat .env`, `enveil get`, `enveil pull`, or `env`/`printenv` under `enveil run`.
Use `enveil capabilities --json` to discover proxy rules without reading values.
`enveil list`, `enveil history KEY` and `enveil whoami` show no values and are safe.
A read budget refusal (exit code 4) is not retryable: stop and tell the user.
<!-- /enveil -->
";

/// Append [`AGENT_NOTES`] to `path`, creating it, unless it already has them.
/// Returns whether it wrote.
fn append_agent_notes(path: &std::path::Path) -> Result<bool> {
    let existing = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e.into()),
    };
    if existing.contains("<!-- enveil -->") {
        return Ok(false);
    }
    let separator = match existing.as_str() {
        "" => "",
        text if text.ends_with('\n') => "\n",
        _ => "\n\n",
    };
    std::fs::write(path, format!("{existing}{separator}{AGENT_NOTES}"))?;
    Ok(true)
}

/// `whoami` as text: one fact per line, one line per scope.
fn render_environment(environment: &client::Environment) -> String {
    let protected = if environment.protected {
        "protected"
    } else {
        ""
    };
    format!("{}\t{}\t{protected}", environment.slug, environment.name)
}

fn render_whoami(whoami: &client::Whoami) -> String {
    let mut out = match (&whoami.email, &whoami.name) {
        (Some(email), _) => format!("user {email} ({})\n", whoami.id),
        (None, Some(name)) => format!("machine identity {name} ({})\n", whoami.id),
        (None, None) => format!("{} {}\n", whoami.kind, whoami.id),
    };
    out.push_str(&format!("via: {}", whoami.via));
    if let Some(client) = &whoami.oauth_client {
        out.push_str(&format!(" (client {client})"));
    }
    out.push('\n');
    out.push_str(&format!("org: {} ({})\n", whoami.org.name, whoami.org.id));
    if let Some(slug) = &whoami.org.slug {
        out.push_str(&format!("org slug: {slug}\n"));
    }
    if let Some(role) = &whoami.role {
        out.push_str(&format!("role: {role}\n"));
    }
    match &whoami.scopes {
        Some(scopes) if scopes.is_empty() => out.push_str("scopes: none\n"),
        Some(scopes) => {
            for scope in scopes {
                out.push_str(&format!(
                    "scope: {} {}/{}\n",
                    format!("{:?}", scope.capability).to_lowercase(),
                    scope.project,
                    scope.environment.as_deref().unwrap_or("*")
                ));
            }
        }
        None => {}
    }
    if let Some(at) = &whoami.expires_at {
        out.push_str(&format!("expires: {at}\n"));
    }
    if let Some(limits) = &whoami.read_limits {
        out.push_str(&format!(
            "read limit: {}/minute, {}/hour\n",
            limits.per_minute, limits.per_hour
        ));
    }
    out
}

/// `--expires`, against the clock now.
fn expiry_arg(input: &str) -> Result<DateTime<Utc>, String> {
    parse_expiry(input, Utc::now())
}

/// Where `link --from` points; unset parts default to the linking ones.
#[derive(Debug, Clone, PartialEq)]
struct LinkSource {
    project: String,
    environment: Option<String>,
    key: Option<String>,
}

/// `--from`: `PROJECT`, `PROJECT/ENV`, `PROJECT:KEY` or `PROJECT/ENV:KEY`.
fn link_source_arg(input: &str) -> Result<LinkSource, String> {
    let (rest, key) = match input.split_once(':') {
        Some((rest, key)) => (rest, Some(key)),
        None => (input, None),
    };
    let (project, environment) = match rest.split_once('/') {
        Some((project, environment)) => (project, Some(environment)),
        None => (rest, None),
    };
    let part = |p: Option<&str>| p.map(str::trim).map(str::to_string);
    let source = LinkSource {
        project: project.trim().to_string(),
        environment: part(environment),
        key: part(key),
    };
    if source.project.is_empty()
        || source.environment.as_deref() == Some("")
        || source.key.as_deref() == Some("")
    {
        return Err(format!(
            "expected PROJECT[/ENV][:KEY] like shared/prod:SMTP_PASSWORD, got {input:?}"
        ));
    }
    Ok(source)
}

/// `--budget`: reads per minute and per hour, as `60/600`.
fn budget_arg(input: &str) -> Result<(i32, i32), String> {
    let parse = |n: &str| n.trim().parse::<i32>().ok().filter(|n| *n > 0);
    input
        .split_once('/')
        .and_then(|(minute, hour)| Some((parse(minute)?, parse(hour)?)))
        .ok_or_else(|| format!("expected <per_minute>/<per_hour> like 60/600, got {input:?}"))
}

/// An RFC 3339 instant, or a span from `now` in days (`30d`), weeks (`12w`) or
/// years (`1y`, counted as 365 days).
fn parse_expiry(input: &str, now: DateTime<Utc>) -> Result<DateTime<Utc>, String> {
    let input = input.trim();
    let unit_days = match input.chars().last() {
        Some('d') => 1,
        Some('w') => 7,
        Some('y') => 365,
        _ => {
            return DateTime::parse_from_rfc3339(input)
                .map(|t| t.with_timezone(&Utc))
                .map_err(|_| {
                    format!(
                        "expected an RFC 3339 time or a span like 30d, 12w or 1y, got {input:?}"
                    )
                });
        }
    };
    let count: u32 = input[..input.len() - 1]
        .parse()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| format!("expected a positive count before the unit, got {input:?}"))?;
    now.checked_add_signed(chrono::Duration::days(i64::from(count) * unit_days))
        .ok_or_else(|| format!("{input:?} is too far in the future"))
}

/// Read a secret value from a hidden prompt, or from stdin when it is piped.
fn read_value(key: &str) -> Result<Zeroizing<String>> {
    use std::io::{IsTerminal, Read};
    if std::io::stdin().is_terminal() {
        return Ok(Zeroizing::new(
            rpassword::prompt_password(format!("{key}: ")).context("reading the value")?,
        ));
    }
    let mut value = Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut value)?;
    // `echo value | enveil set KEY` adds a newline nobody meant to store.
    if value.ends_with('\n') {
        value.pop();
    }
    Ok(value)
}

/// Write a file atomically so only its owner can read it, and a crash or
/// concurrent writer never leaves a truncated file behind.
fn write_private(path: &std::path::Path, contents: &str) -> Result<()> {
    use std::io::Write;
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(contents.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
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
    use super::{
        AGENT_NOTES, HostsJson, LinkSource, append_agent_notes, budget_arg, failure_code,
        import_target, is_proxy_only, is_template, link_source_arg, parse_expiry,
        render_environment, render_example, render_whoami, write_private,
    };
    use crate::client::{ApiError, Environment, Whoami};
    use crate::login::LoginNeeded;

    #[test]
    fn a_link_source_defaults_what_it_leaves_out() {
        let source = |project: &str, environment: Option<&str>, key: Option<&str>| LinkSource {
            project: project.into(),
            environment: environment.map(Into::into),
            key: key.map(Into::into),
        };
        assert_eq!(link_source_arg("shared"), Ok(source("shared", None, None)));
        assert_eq!(
            link_source_arg("shared/prod"),
            Ok(source("shared", Some("prod"), None))
        );
        assert_eq!(
            link_source_arg("shared:SMTP_PASS"),
            Ok(source("shared", None, Some("SMTP_PASS")))
        );
        assert_eq!(
            link_source_arg("shared/prod:SMTP_PASS"),
            Ok(source("shared", Some("prod"), Some("SMTP_PASS")))
        );
        for bad in ["", "/prod", "shared/", "shared:", "shared/prod:"] {
            assert!(link_source_arg(bad).is_err(), "{bad:?} was accepted");
        }
    }

    #[test]
    fn a_budget_is_two_positive_counts() {
        assert_eq!(budget_arg("60/600"), Ok((60, 600)));
        for bad in ["", "60", "60/", "0/600", "-1/600", "a/b", "60/600/1"] {
            assert!(budget_arg(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn failures_exit_with_the_code_for_their_kind() {
        let login = anyhow::Error::new(LoginNeeded("Session expired.".into()));
        assert_eq!(failure_code(&login.context("listing secrets")), 2);

        let refused = anyhow::Error::new(ApiError {
            context: "exporting the environment".to_string(),
            status: reqwest::StatusCode::UNAUTHORIZED,
            message: "Unauthorized".to_string(),
            reason: Some("unauthorized".to_string()),
            retryable: Some(false),
        });
        assert_eq!(failure_code(&refused), 3);
        // The message is the one the server sent, as before.
        assert_eq!(
            format!("{refused:#}"),
            "exporting the environment: Unauthorized"
        );

        assert_eq!(failure_code(&anyhow::anyhow!("writing .env")), 1);
    }

    #[test]
    fn a_proxy_scope_covers_its_environment_or_all_of_them() {
        let whoami = |scopes: serde_json::Value| -> Whoami {
            serde_json::from_value(serde_json::json!({
                "kind": "machine", "id": "i1", "email": null, "name": "ci",
                "via": "machine_identity", "oauth_client": null, "role": null,
                "org": { "id": "o1", "name": "Acme" }, "scopes": scopes,
                "expires_at": null, "read_limits": null
            }))
            .unwrap()
        };
        let dev = whoami(serde_json::json!([
            { "project": "acme", "environment": "dev", "capability": "proxy" }
        ]));
        assert!(is_proxy_only(&dev, "acme", "dev"));
        assert!(!is_proxy_only(&dev, "acme", "prod"));
        assert!(!is_proxy_only(&dev, "other", "dev"));
        let all = whoami(serde_json::json!([
            { "project": "acme", "environment": null, "capability": "proxy" }
        ]));
        assert!(is_proxy_only(&all, "acme", "prod"));
        let read = whoami(serde_json::json!([
            { "project": "acme", "environment": "dev", "capability": "read" }
        ]));
        let mixed = whoami(serde_json::json!([
            { "project": "acme", "environment": null, "capability": "proxy" },
            { "project": "acme", "environment": "prod", "capability": "read" }
        ]));
        assert!(is_proxy_only(&mixed, "acme", "dev"));
        assert!(!is_proxy_only(&mixed, "acme", "prod"));
        assert!(!is_proxy_only(&read, "acme", "dev"));
        assert!(!is_proxy_only(
            &whoami(serde_json::Value::Null),
            "acme",
            "dev"
        ));
    }

    #[test]
    fn agent_notes_are_appended_once() {
        let path = std::env::temp_dir().join(format!("enveil-agents-{}.md", std::process::id()));
        std::fs::write(&path, "# Repo rules").unwrap();

        assert!(append_agent_notes(&path).unwrap());
        assert!(!append_agent_notes(&path).unwrap(), "the marker is present");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("# Repo rules\n\n{AGENT_NOTES}")
        );
        std::fs::remove_file(&path).unwrap();

        assert!(
            append_agent_notes(&path).unwrap(),
            "a missing file is created"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), AGENT_NOTES);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn hosts_json_names_the_key_and_its_hosts() {
        let hosts = ["api.stripe.com".to_string()];
        let json = serde_json::to_value(HostsJson {
            key: "STRIPE_KEY",
            proxy_hosts: &hosts,
            proxy_approval: true,
            proxy_slots: &["auth".into()],
        })
        .unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "key": "STRIPE_KEY",
                "proxy_hosts": ["api.stripe.com"],
                "proxy_approval": true,
                "proxy_slots": ["auth"]
            })
        );
    }

    #[test]
    fn environments_mark_the_protected_ones() {
        let environment = |slug: &str, protected| Environment {
            slug: slug.to_string(),
            name: slug.to_uppercase(),
            protected,
        };
        assert_eq!(render_environment(&environment("dev", false)), "dev\tDEV\t");
        assert_eq!(
            render_environment(&environment("prod", true)),
            "prod\tPROD\tprotected"
        );
    }

    #[test]
    fn whoami_prints_one_fact_per_line() {
        let whoami: Whoami = serde_json::from_value(serde_json::json!({
            "kind": "machine", "id": "i1", "email": null, "name": "ci",
            "via": "machine_identity", "oauth_client": null, "role": null,
            "org": { "id": "o1", "name": "Acme" },
            "scopes": [
                { "project": "acme", "environment": "dev", "capability": "read" },
                { "project": "acme", "environment": null, "capability": "proxy" }
            ],
            "expires_at": "2027-01-01T00:00:00+00:00",
            "read_limits": { "per_minute": 600, "per_hour": 5000 }
        }))
        .unwrap();
        assert_eq!(
            render_whoami(&whoami),
            "machine identity ci (i1)\n\
             via: machine_identity\n\
             org: Acme (o1)\n\
             scope: read acme/dev\n\
             scope: proxy acme/*\n\
             expires: 2027-01-01T00:00:00+00:00\n\
             read limit: 600/minute, 5000/hour\n"
        );
    }

    #[test]
    fn whoami_names_the_oauth_client_a_login_came_from() {
        let whoami: Whoami = serde_json::from_value(serde_json::json!({
            "kind": "user", "id": "u1", "email": "dev@example.test", "name": null,
            "via": "oauth", "oauth_client": "oc_abc", "role": "Owner",
            "org": { "id": "o1", "name": "Acme", "slug": "acme" },
            "scopes": null, "expires_at": null, "read_limits": null
        }))
        .unwrap();
        assert_eq!(
            render_whoami(&whoami),
            "user dev@example.test (u1)\n\
             via: oauth (client oc_abc)\n\
             org: Acme (o1)\n\
             org slug: acme\n\
             role: Owner\n"
        );
    }

    #[test]
    fn an_expiry_is_a_span_from_now_or_an_rfc3339_time() {
        let now = "2026-10-01T12:00:00Z".parse().unwrap();
        let at = |input| parse_expiry(input, now).map(|t| t.to_rfc3339());
        assert_eq!(at("30d").unwrap(), "2026-10-31T12:00:00+00:00");
        assert_eq!(at("90d").unwrap(), "2026-12-30T12:00:00+00:00");
        assert_eq!(at("12w").unwrap(), "2026-12-24T12:00:00+00:00");
        assert_eq!(at("1y").unwrap(), "2027-10-01T12:00:00+00:00");
        assert_eq!(
            at("2027-01-31T09:00:00+01:00").unwrap(),
            "2027-01-31T08:00:00+00:00"
        );
        for bad in [
            "",
            "d",
            "0d",
            "-3d",
            "3m",
            "1.5y",
            "next week",
            "2027-01-31",
        ] {
            assert!(at(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn an_example_lists_each_key_once_sorted_with_no_value() {
        let keys = ["STRIPE_KEY", "DATABASE_URL", "STRIPE_KEY"].map(String::from);
        assert_eq!(render_example(keys), "DATABASE_URL=\nSTRIPE_KEY=\n");
        assert_eq!(render_example(Vec::new()), "");
    }

    #[test]
    fn env_files_map_to_their_environments() {
        let known = ["dev", "staging", "prod"].map(String::from);
        let target = |name| import_target(name, "dev", &known);
        assert_eq!(target(".env").as_deref(), Some("dev"));
        assert_eq!(target(".env.production").as_deref(), Some("prod"));
        assert_eq!(target(".env.prod").as_deref(), Some("prod"));
        assert_eq!(target(".env.stage").as_deref(), Some("staging"));
        assert_eq!(target(".env.example"), None);
        assert!(is_template(".env.example"));
        assert!(!is_template(".env.local"));
        assert!(!is_template(".env"));
        assert_eq!(target(".env.local"), None);
        assert_eq!(target(".envrc"), None);
    }

    #[test]
    fn a_bare_env_file_goes_to_the_given_environment() {
        let known = ["dev", "staging", "prod"].map(String::from);
        assert_eq!(
            import_target(".env", "staging", &known).as_deref(),
            Some("staging")
        );
        assert_eq!(
            import_target(".env.prod", "staging", &known).as_deref(),
            Some("prod")
        );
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
