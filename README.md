
# Secure Config Sync for Git Projects

This project provides a SaaS and CLI tool written in Rust to help securely sync configuration files such as `.env` or `secret.json` for Git-based projects. These files often contain sensitive information like API keys, credentials, and secrets, which should not be committed to version control systems. This tool addresses the common practice of insecurely sharing these files (e.g., via copy-paste or messaging apps like Teams) and offers a secure, automated solution.

Config files may contain sensitive information like usernames, passwords, and authentication tokens. Pushing these files to a remote repository can compromise the security of your project and expose your team to potential risks.


## Features

- Written in Rust.
- Generate the .env.example file for documentation and developer onboarding.
- Sync configuration files across multiple environments and team members.
- Updates you .gitignore file to exclude the configuration files.
- Fits into existing development workflows and CI/CD pipelines.


1. **Encryption**  
   - All configuration files are encrypted before syncing, ensuring that sensitive information remains secure even if intercepted.

2. **Cloud Integration**  
   - Sync files via secure cloud storage options like AWS S3, Azure Blob Storage, or through secret management services like HashiCorp Vault or AWS Secrets Manager.

3. **Authentication & Permissions**  
   - Supports OAuth or API key authentication, with role-based access control to ensure only authorized users can access or modify config files.

4. **Versioning & Auditing**  
   - Keep a history of changes and access logs, providing transparency and traceability for compliance needs.

5. **Environment-Specific Files**  
   - Manage different config files for development, staging, and production environments, making it easy to switch between setups.

6. **Automated Sync**  
   - Automatically sync configuration files when changes are made, reducing the need for manual interventions and ensuring the latest configurations are always available.

7. **Cross-Platform CLI**  
   - The CLI tool is cross-platform and easy to integrate into existing development workflows.

## Why Use This Tool?

- Avoid insecure sharing of sensitive configuration files.
- Ensure team members always have the latest and correct environment configurations.
- Comply with security and auditing requirements while managing secrets.


## Thoughts on the problem
- Should db return result or Result<Option<Entity>> ? 
- All entities should have a unique name (project, file)


---

Collection: `places`

```text
{
  "_id": {
    "$oid": "651aea5870299b120736f442"
  },
  "name": "Broadway Center",
  "url": "bc.example.net"
},
{
  "_id": {
    "$oid": "651aea5870299b120736f444"
  },
  "name": "Here",
  "url": "bh.example.net"
}
```

Collection: `people`

```text
{
  "_id": {
    "$oid": "651aebeb70299b120736f443"
  },
  "name": "Erin",
  "url": "bc.example.net/Erin",
  "places_ids": ["651aea5870299b120736f442", "651aea5870299b120736f444"]
}
```


Expected Output
```json
{
"name": "Erin",
  "url": "bc.example.net/Erin",
  "places": [
    {
      "name": "Broadway Center",
      "url": "bc.example.net"
    },
    {
      "name": "Here",
      "url": "bh.example.net"
    }
  ]
}
```