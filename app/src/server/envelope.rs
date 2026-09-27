//! Envelope encryption for secret values.
//!
//! Values are never encrypted under the deployment's master key directly. Each
//! project holds its own data key (DEK), and the database stores only that key
//! wrapped under the master key (`ENCRYPTION_KEY`). Values are encrypted under
//! the project's DEK.
//!
//! The indirection buys two things. Rotating the master key rewrites one short
//! column per project rather than re-encrypting every secret value in the
//! database. And destroying a project's wrapped key makes its ciphertext
//! unreadable without having to find and overwrite the rows it protected.
//!
//! Unwrapped key material is held in a [`SecretBox`] so it is zeroed when
//! dropped rather than left in freed heap memory for the rest of the process's
//! life.
//!
//! Both layers are bound to where they live with AES-GCM associated data, so
//! someone who can write to the database still cannot move ciphertext around:
//!
//! - a wrapped key to its project and the master key that wrapped it — it
//!   cannot be copied into another project's row;
//! - a value to its project, environment and key name — `prod`'s value cannot
//!   be copied into `dev`, where a wider-scoped agent could read it.
//!
//! Stored forms carry a version, and a wrapped key names its master key
//! (`v2:<key id>:<ciphertext>`), so a mismatched `ENCRYPTION_KEY` is reported
//! as exactly that.

use crypto::encryption::{
    KEY_LENGTH, decrypt_secret_with_aad, encode_key, encrypt_secret_with_aad, generate_key,
    parse_key,
};
use secrecy::{ExposeSecret, SecretBox};
use uuid::Uuid;

use crate::models::AppError;

const FORMAT: &str = "v2";

/// An unwrapped project data key, and the project it belongs to. Zeroed on drop.
pub struct ProjectKey {
    key: SecretBox<[u8; KEY_LENGTH]>,
    project_id: Uuid,
}

impl ProjectKey {
    fn new(bytes: [u8; KEY_LENGTH], project_id: Uuid) -> Self {
        Self {
            key: SecretBox::new(Box::new(bytes)),
            project_id,
        }
    }

    fn bytes(&self) -> &[u8; KEY_LENGTH] {
        self.key.expose_secret()
    }
}

/// A short, stable id for a master key: which `ENCRYPTION_KEY` wrapped a row.
/// A hash, so it identifies the key without revealing anything usable.
pub fn master_key_id(master: &[u8; KEY_LENGTH]) -> String {
    let digest = crypto::sha256::hash_api_key(&format!("enveil-master-key:{}", encode_key(master)));
    digest[..16].to_string()
}

fn key_aad(project_id: Uuid, key_id: &str) -> String {
    format!("enveil:data-key:{project_id}:{key_id}")
}

fn value_aad(project_id: Uuid, environment_id: Uuid, key: &str) -> String {
    format!("enveil:value:{project_id}:{environment_id}:{key}")
}

/// Mint a data key for a new project and return it wrapped under `master`.
///
/// The unwrapped key is deliberately not returned: a caller that needs it for
/// an immediate write should [`unwrap_data_key`] the result, so there is one
/// path that produces usable key material rather than two.
pub fn wrap_new_data_key(master: &[u8; KEY_LENGTH], project_id: Uuid) -> Result<String, AppError> {
    wrap_data_key(&ProjectKey::new(generate_key(), project_id), master)
}

fn wrap_data_key(dek: &ProjectKey, master: &[u8; KEY_LENGTH]) -> Result<String, AppError> {
    let key_id = master_key_id(master);
    let sealed = encrypt_secret_with_aad(
        &encode_key(dek.bytes()),
        master,
        key_aad(dek.project_id, &key_id).as_bytes(),
    )
    .map_err(|e| AppError::Internal(format!("Could not wrap project key: {e}")))?;
    Ok(format!("{FORMAT}:{key_id}:{sealed}"))
}

/// Recover a project's data key from its stored wrapped form.
pub fn unwrap_data_key(
    wrapped: &str,
    master: &[u8; KEY_LENGTH],
    project_id: Uuid,
) -> Result<ProjectKey, AppError> {
    let Some((key_id, sealed)) = wrapped
        .strip_prefix(FORMAT)
        .and_then(|rest| rest.strip_prefix(':'))
        .and_then(|rest| rest.split_once(':'))
    else {
        return Err(AppError::Internal(
            "Project key is in an unsupported format".to_string(),
        ));
    };
    // A mismatch here means the deployment is configured with a different
    // master key than this row was written under — say so, rather than
    // surfacing it as "secret not found" three layers up.
    let current = master_key_id(master);
    if key_id != current {
        return Err(AppError::Internal(format!(
            "Project key was wrapped under master key {key_id}, but ENCRYPTION_KEY is {current}"
        )));
    }
    let encoded = decrypt_secret_with_aad(sealed, master, key_aad(project_id, key_id).as_bytes())
        .map_err(|e| {
        AppError::Internal(format!(
            "Could not unwrap project key; it does not belong to this project ({e})"
        ))
    })?;
    let bytes = parse_key(&encoded)
        .map_err(|e| AppError::Internal(format!("Unwrapped project key is malformed: {e}")))?;
    Ok(ProjectKey::new(bytes, project_id))
}

/// Encrypt one secret value under its project's data key, bound to the
/// environment and key name it is stored under.
pub fn encrypt_value(
    plaintext: &str,
    dek: &ProjectKey,
    environment_id: Uuid,
    key: &str,
) -> Result<String, AppError> {
    let sealed = encrypt_secret_with_aad(
        plaintext,
        dek.bytes(),
        value_aad(dek.project_id, environment_id, key).as_bytes(),
    )
    .map_err(|e| AppError::Internal(format!("Could not encrypt secret: {e}")))?;
    Ok(format!("{FORMAT}:{sealed}"))
}

/// Decrypt one secret value. Fails if the ciphertext was stored anywhere other
/// than this project, environment and key.
pub fn decrypt_value(
    ciphertext: &str,
    dek: &ProjectKey,
    environment_id: Uuid,
    key: &str,
) -> Result<String, AppError> {
    let sealed = ciphertext
        .strip_prefix(FORMAT)
        .and_then(|rest| rest.strip_prefix(':'))
        .ok_or_else(|| AppError::Internal("Secret is in an unsupported format".to_string()))?;
    decrypt_secret_with_aad(
        sealed,
        dek.bytes(),
        value_aad(dek.project_id, environment_id, key).as_bytes(),
    )
    .map_err(|e| AppError::Internal(format!("Could not decrypt secret: {e}")))
}

/// Re-wrap a project's data key under a new master key.
///
/// Master-key rotation: unwrap with the old key, wrap with the new, write back
/// the one column. The values themselves are untouched.
pub fn rewrap_data_key(
    wrapped: &str,
    project_id: Uuid,
    old_master: &[u8; KEY_LENGTH],
    new_master: &[u8; KEY_LENGTH],
) -> Result<String, AppError> {
    let dek = unwrap_data_key(wrapped, old_master, project_id)?;
    wrap_data_key(&dek, new_master)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENV: Uuid = Uuid::from_u128(1);

    fn project() -> Uuid {
        Uuid::new_v4()
    }

    fn key_for(master: &[u8; KEY_LENGTH], project_id: Uuid) -> ProjectKey {
        unwrap_data_key(
            &wrap_new_data_key(master, project_id).unwrap(),
            master,
            project_id,
        )
        .unwrap()
    }

    #[test]
    fn a_value_round_trips_through_the_envelope() {
        let master = generate_key();
        let dek = key_for(&master, project());

        let ciphertext = encrypt_value("postgres://user:pw@host/db", &dek, ENV, "DB").unwrap();
        assert_eq!(
            decrypt_value(&ciphertext, &dek, ENV, "DB").unwrap(),
            "postgres://user:pw@host/db"
        );
    }

    #[test]
    fn ciphertext_does_not_contain_the_plaintext() {
        let master = generate_key();
        let id = project();
        let wrapped = wrap_new_data_key(&master, id).unwrap();
        let dek = unwrap_data_key(&wrapped, &master, id).unwrap();

        let ciphertext = encrypt_value("hunter2", &dek, ENV, "PW").unwrap();
        assert!(!ciphertext.contains("hunter2"));
        // The wrapped key must not leak either.
        assert!(!wrapped.contains("hunter2"));
    }

    #[test]
    fn encrypting_the_same_value_twice_gives_different_ciphertext() {
        // A fresh nonce per write: otherwise equal values across environments
        // would be visibly equal in the database.
        let master = generate_key();
        let dek = key_for(&master, project());
        let a = encrypt_value("same", &dek, ENV, "K").unwrap();
        let b = encrypt_value("same", &dek, ENV, "K").unwrap();
        assert_ne!(a, b);
        assert_eq!(
            decrypt_value(&a, &dek, ENV, "K").unwrap(),
            decrypt_value(&b, &dek, ENV, "K").unwrap()
        );
    }

    #[test]
    fn the_wrong_master_key_cannot_unwrap() {
        let master = generate_key();
        let id = project();
        let wrapped = wrap_new_data_key(&master, id).unwrap();
        let attacker = generate_key();
        assert!(unwrap_data_key(&wrapped, &attacker, id).is_err());
    }

    #[test]
    fn one_projects_key_cannot_read_anothers_values() {
        let master = generate_key();
        let a = key_for(&master, project());
        let b = key_for(&master, project());

        let ciphertext = encrypt_value("project a secret", &a, ENV, "K").unwrap();
        assert!(decrypt_value(&ciphertext, &b, ENV, "K").is_err());
    }

    #[test]
    fn a_wrapped_key_cannot_be_moved_to_another_project() {
        let master = generate_key();
        let wrapped = wrap_new_data_key(&master, project()).unwrap();
        assert!(unwrap_data_key(&wrapped, &master, project()).is_err());
    }

    #[test]
    fn a_value_cannot_be_moved_to_another_environment_or_key() {
        let master = generate_key();
        let dek = key_for(&master, project());
        let prod = Uuid::from_u128(2);
        let ciphertext = encrypt_value("prod secret", &dek, prod, "DB").unwrap();

        assert!(decrypt_value(&ciphertext, &dek, ENV, "DB").is_err());
        assert!(decrypt_value(&ciphertext, &dek, prod, "OTHER").is_err());
        assert_eq!(
            decrypt_value(&ciphertext, &dek, prod, "DB").unwrap(),
            "prod secret"
        );
    }

    #[test]
    fn tampered_ciphertext_is_rejected_rather_than_returned() {
        // AES-GCM authenticates; a flipped character must fail, not decrypt to
        // something plausible.
        let master = generate_key();
        let dek = key_for(&master, project());
        let ciphertext = encrypt_value("value", &dek, ENV, "K").unwrap();

        let mut tampered = ciphertext.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });

        assert!(decrypt_value(&tampered, &dek, ENV, "K").is_err());
    }

    #[test]
    fn master_key_rotation_preserves_existing_values() {
        let old = generate_key();
        let id = project();
        let wrapped = wrap_new_data_key(&old, id).unwrap();
        let ciphertext = {
            let dek = unwrap_data_key(&wrapped, &old, id).unwrap();
            encrypt_value("survives rotation", &dek, ENV, "K").unwrap()
        };

        let new = generate_key();
        let rewrapped = rewrap_data_key(&wrapped, id, &old, &new).unwrap();

        // The value was never re-encrypted, only the key was re-wrapped.
        let dek = unwrap_data_key(&rewrapped, &new, id).unwrap();
        assert_eq!(
            decrypt_value(&ciphertext, &dek, ENV, "K").unwrap(),
            "survives rotation"
        );
        let err = unwrap_data_key(&rewrapped, &old, id).err().unwrap();
        assert!(err.to_string().contains("master key"), "{err}");
    }
}
