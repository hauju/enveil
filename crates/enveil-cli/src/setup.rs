//! Interactive first run. Scripts can still use init and import separately.
use std::io::{self, Write};

use anyhow::{Context, Result, bail};

use crate::{Client, ProjectConfig, Publish, config, import_target, login, push_file};

fn prompt(question: &str) -> Result<String> {
    eprint!("{question} ");
    io::stderr().flush()?;
    let mut line = String::new();
    if io::stdin().read_line(&mut line)? == 0 {
        bail!("Setup cancelled. Use `enveil init` for non-interactive setup.");
    }
    Ok(line.trim().to_owned())
}

pub(super) fn confirm(question: &str) -> Result<bool> {
    Ok(matches!(
        prompt(&format!("{question} [y/N]"))?
            .to_lowercase()
            .as_str(),
        "y" | "yes"
    ))
}

pub async fn setup(
    server: Option<String>,
    project: Option<String>,
    environment: Option<String>,
) -> Result<()> {
    let dir = std::env::current_dir()?;
    let path = dir.join(config::FILE_NAME);
    if let Some((_, existing)) = ProjectConfig::find(&dir)? {
        bail!(
            "Already configured by {}. Run `enveil doctor` to check it or `enveil import --dry-run` to preview changes.",
            existing.display()
        );
    }
    let server = match server.or_else(|| std::env::var("ENVEIL_SERVER").ok()) {
        Some(url) => url,
        None => prompt("Enveil server URL:")?,
    };
    let url =
        reqwest::Url::parse(&server).context("Enter the full server URL, including https://")?;
    if !matches!(url.scheme(), "https" | "http")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!("Use an HTTP(S) server URL without credentials, query or fragment.");
    }
    let credential = match config::token(&server, None).await {
        Err(err) if err.is::<login::LoginNeeded>() => {
            login::login(&server).await?;
            config::token(&server, None).await?
        }
        other => other?,
    };
    let client = Client::new(&server, credential)?;
    let identity = client.whoami().await?;
    println!("Organization: {} on {server}", identity.org.name);
    let projects = client.projects().await?;
    let mut project = match project {
        Some(slug) => slug,
        None => {
            for project in &projects {
                println!("  {}  ({})", project.slug, project.name);
            }
            prompt("Project slug or new project name:")?
        }
    };
    if project.is_empty() {
        bail!("Enter a project slug or name.");
    }
    if !projects.iter().any(|p| p.slug == project) {
        if !confirm(&format!("Create {project} in {}?", identity.org.name))? {
            bail!("No project selected.");
        }
        project = client.create_project(&project).await?.slug;
    }
    let known: Vec<_> = client
        .environments(&project)
        .await?
        .into_iter()
        .map(|e| e.slug)
        .collect();
    let environment = match environment {
        Some(env) => env,
        None => {
            let env = prompt(&format!("Environment ({}) [dev]:", known.join(", ")))?;
            if env.is_empty() {
                "dev".to_owned()
            } else {
                env
            }
        }
    };
    if !known.contains(&environment) {
        bail!(
            "Unknown environment {environment}. Choose from {}.",
            known.join(", ")
        );
    }
    let config = ProjectConfig {
        server,
        project,
        environment,
        org: None,
    };
    config.write(&path)?;
    println!(
        "Connected {} to {}/{}.",
        path.display(),
        config.project,
        config.environment
    );

    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if let Some(target) = import_target(&name, &config.environment, &known)
            && entry.file_type()?.is_file()
        {
            files.push((name, target));
        }
    }
    files.sort();
    for (name, target) in files {
        if confirm(&format!(
            "Compare {name} with {}/{target}? This reads existing values without printing them.",
            config.project
        ))? {
            push_file(
                &client,
                &config.project,
                &target,
                name.as_ref(),
                Publish::Ask,
            )
            .await?;
        }
    }
    println!("Run `enveil doctor` to check access.");
    Ok(())
}
