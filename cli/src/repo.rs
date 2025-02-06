use pilax_core::Result;
use sha2::{Digest, Sha256};

pub async fn get_git_repo_hash() -> Result<Option<String>> {
    // Discover the repository starting from the current directory.
    let repo = git2::Repository::discover(".")
        .map_err(|e| format!("Could not find a git repository: {}", e))?;

    // Attempt to get the remote URL from the "origin" remote.
    let remote_url = repo
        .find_remote("origin")
        .ok()
        .and_then(|r| r.url().map(|s| s.to_owned()));

    if let Some(url) = remote_url {
        if let Some(canonical) = canonicalize_remote_url(&url) {
            println!("Canonical URL: {}", canonical);
            let mut hasher = Sha256::new();
            hasher.update(url.as_bytes());
            let hash = format!("{:x}", hasher.finalize());
            println!("Hash: {}", hash);
            return Ok(Some(hash));
        }
    }
    Ok(None)
}

fn canonicalize_remote_url(url: &str) -> Option<String> {
    if let Ok(parsed) = url::Url::parse(url) {
        // For HTTPS URLs, use host and path.
        let host = parsed.host_str()?;
        let path = parsed.path();
        return Some(format!("{}/{}", host, path.trim_start_matches('/')));
    } else {
        // For SSH URLs, e.g., "git@github.com:user/repo.git"
        // Split the URL by '@' and ':' to extract host and path.
        if url.contains('@') && url.contains(':') {
            let parts: Vec<&str> = url.split('@').collect();
            if parts.len() == 2 {
                let host_and_path: Vec<&str> = parts[1].splitn(2, ':').collect();
                if host_and_path.len() == 2 {
                    let host = host_and_path[0];
                    let path = host_and_path[1];
                    return Some(format!("{}/{}", host, path));
                }
            }
        }
    }
    None
}
