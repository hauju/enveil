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

use crypto::encryption::{
    KEY_LENGTH, decrypt_secret, encode_key, encrypt_secret, generate_key, parse_key,
};
use secrecy::{ExposeSecret, SecretBox};

use crate::models::AppError;

/// An unwrapped project data key. Zeroed on drop.
pub struct ProjectKey(SecretBox<[u8; KEY_LENGTH]>);

impl ProjectKey {
    fn new(bytes: [u8; KEY_LENGTH]) -> Self {
        Self(SecretBox::new(Box::new(bytes)))
    }

    fn bytes(&self) -> &[u8; KEY_LENGTH] {
        self.0.expose_secret()
    }
}

/// Mint a data key for a new project and return it wrapped under `master`.
///
/// The unwrapped key is deliberately not returned: a caller that needs it for
/// an immediate write should [`unwrap_data_key`] the result, so there is one
/// path that produces usable key material rather than two.
pub fn wrap_new_data_key(master: &[u8; KEY_LENGTH]) -> Result<String, AppError> {
    let dek = ProjectKey::new(generate_key());
    wrap_data_key(&dek, master)
}

fn wrap_data_key(dek: &ProjectKey, master: &[u8; KEY_LENGTH]) -> Result<String, AppError> {
    encrypt_secret(&encode_key(dek.bytes()), master)
        .map_err(|e| AppError::Internal(format!("Could not wrap project key: {e}")))
}

/// Recover a project's data key from its stored wrapped form.
pub fn unwrap_data_key(wrapped: &str, master: &[u8; KEY_LENGTH]) -> Result<ProjectKey, AppError> {
    // A failure here means the master key does not match the one this row was
    // written under — a misconfigured deployment, not a bad request. Saying so
    // plainly beats surfacing it as "secret not found" three layers up.
    let encoded = decrypt_secret(wrapped, master).map_err(|e| {
        AppError::Internal(format!(
            "Could not unwrap project key; is ENCRYPTION_KEY the one this data was written with? ({e})"
        ))
    })?;
    let bytes = parse_key(&encoded)
        .map_err(|e| AppError::Internal(format!("Unwrapped project key is malformed: {e}")))?;
    Ok(ProjectKey::new(bytes))
}

/// Encrypt one secret value under a project's data key.
pub fn encrypt_value(plaintext: &str, dek: &ProjectKey) -> Result<String, AppError> {
    encrypt_secret(plaintext, dek.bytes())
        .map_err(|e| AppError::Internal(format!("Could not encrypt secret: {e}")))
}

/// Decrypt one secret value under a project's data key.
pub fn decrypt_value(ciphertext: &str, dek: &ProjectKey) -> Result<String, AppError> {
    decrypt_secret(ciphertext, dek.bytes())
        .map_err(|e| AppError::Internal(format!("Could not decrypt secret: {e}")))
}

/// Re-wrap a project's data key under a new master key.
///
/// Master-key rotation: unwrap with the old key, wrap with the new, write back
/// the one column. The values themselves are untouched.
///
/// Kept without a caller on purpose. It is the recovery path for a leaked
/// `ENCRYPTION_KEY`, and it is what makes the claim in this module's docs — that
/// rotation costs one column per project — true rather than aspirational. The
/// operator command that drives it is not written yet; the tests are what keep
/// this honest in the meantime.
#[allow(dead_code)]
pub fn rewrap_data_key(
    wrapped: &str,
    old_master: &[u8; KEY_LENGTH],
    new_master: &[u8; KEY_LENGTH],
) -> Result<String, AppError> {
    let dek = unwrap_data_key(wrapped, old_master)?;
    wrap_data_key(&dek, new_master)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_round_trips_through_the_envelope() {
        let master = generate_key();
        let wrapped = wrap_new_data_key(&master).unwrap();
        let dek = unwrap_data_key(&wrapped, &master).unwrap();

        let ciphertext = encrypt_value("postgres://user:pw@host/db", &dek).unwrap();
        assert_eq!(
            decrypt_value(&ciphertext, &dek).unwrap(),
            "postgres://user:pw@host/db"
        );
    }

    #[test]
    fn ciphertext_does_not_contain_the_plaintext() {
        let master = generate_key();
        let wrapped = wrap_new_data_key(&master).unwrap();
        let dek = unwrap_data_key(&wrapped, &master).unwrap();

        let ciphertext = encrypt_value("hunter2", &dek).unwrap();
        assert!(!ciphertext.contains("hunter2"));
        // The wrapped key must not leak either.
        assert!(!wrapped.contains("hunter2"));
    }

    #[test]
    fn encrypting_the_same_value_twice_gives_different_ciphertext() {
        // A fresh nonce per write: otherwise equal values across environments
        // would be visibly equal in the database.
        let master = generate_key();
        let dek = unwrap_data_key(&wrap_new_data_key(&master).unwrap(), &master).unwrap();
        let a = encrypt_value("same", &dek).unwrap();
        let b = encrypt_value("same", &dek).unwrap();
        assert_ne!(a, b);
        assert_eq!(
            decrypt_value(&a, &dek).unwrap(),
            decrypt_value(&b, &dek).unwrap()
        );
    }

    #[test]
    fn the_wrong_master_key_cannot_unwrap() {
        let master = generate_key();
        let wrapped = wrap_new_data_key(&master).unwrap();
        let attacker = generate_key();
        assert!(unwrap_data_key(&wrapped, &attacker).is_err());
    }

    #[test]
    fn one_projects_key_cannot_read_anothers_values() {
        let master = generate_key();
        let a = unwrap_data_key(&wrap_new_data_key(&master).unwrap(), &master).unwrap();
        let b = unwrap_data_key(&wrap_new_data_key(&master).unwrap(), &master).unwrap();

        let ciphertext = encrypt_value("project a secret", &a).unwrap();
        assert!(decrypt_value(&ciphertext, &b).is_err());
    }

    #[test]
    fn tampered_ciphertext_is_rejected_rather_than_returned() {
        // AES-GCM authenticates; a flipped character must fail, not decrypt to
        // something plausible.
        let master = generate_key();
        let dek = unwrap_data_key(&wrap_new_data_key(&master).unwrap(), &master).unwrap();
        let ciphertext = encrypt_value("value", &dek).unwrap();

        let mut tampered = ciphertext.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });

        assert!(decrypt_value(&tampered, &dek).is_err());
    }

    #[test]
    fn master_key_rotation_preserves_existing_values() {
        let old = generate_key();
        let wrapped = wrap_new_data_key(&old).unwrap();
        let ciphertext = {
            let dek = unwrap_data_key(&wrapped, &old).unwrap();
            encrypt_value("survives rotation", &dek).unwrap()
        };

        let new = generate_key();
        let rewrapped = rewrap_data_key(&wrapped, &old, &new).unwrap();

        // The value was never re-encrypted, only the key was re-wrapped.
        let dek = unwrap_data_key(&rewrapped, &new).unwrap();
        assert_eq!(
            decrypt_value(&ciphertext, &dek).unwrap(),
            "survives rotation"
        );
        assert!(unwrap_data_key(&rewrapped, &old).is_err());
    }
}
