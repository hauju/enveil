//! The local root CA the proxy signs its per-host certificates with.
//!
//! One per machine, kept in the user's config directory, so the bundle a child
//! trusts stays the same across runs. The key never leaves that directory and
//! is readable by its owner only.

use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

use base64::Engine;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SerialNumber,
};
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use zeroize::Zeroizing;

const CA_NAME: &str = "enveil local proxy CA";

pub struct Ca {
    issuer: Issuer<'static, KeyPair>,
    cert_pem: String,
    cert_der: CertificateDer<'static>,
    /// One key for every leaf: generating a key per host would cost a
    /// keypair per new hostname for no gain, since the CA key is what a
    /// client trusts.
    leaf_key: KeyPair,
    leaves: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

impl Ca {
    /// Load `ca.pem` and `ca.key` from `dir`, or create them.
    pub fn load_or_create(dir: &Path) -> io::Result<Self> {
        let cert_path = dir.join("ca.pem");
        let key_path = dir.join("ca.key");

        let (cert_pem, key) = if cert_path.exists() && key_path.exists() {
            let key_pem = Zeroizing::new(std::fs::read_to_string(&key_path)?);
            let key = KeyPair::from_pem(&key_pem).map_err(invalid)?;
            (std::fs::read_to_string(&cert_path)?, key)
        } else {
            create_private_dir(dir)?;
            let key = KeyPair::generate().map_err(invalid)?;
            let cert = ca_params().self_signed(&key).map_err(invalid)?;
            let key_pem = Zeroizing::new(key.serialize_pem());
            write_private(&key_path, &key_pem)?;
            write_private(&cert_path, &cert.pem())?;
            (cert.pem(), key)
        };

        let cert_der = pem_to_der(&cert_pem)?;
        Ok(Self {
            // Rebuilt from the same parameters rather than parsed from the
            // file: a leaf needs only the issuer's name and key, and both are
            // fixed, so no certificate parser is needed.
            issuer: Issuer::new(ca_params(), key),
            cert_pem,
            cert_der,
            leaf_key: KeyPair::generate().map_err(invalid)?,
            leaves: Mutex::new(HashMap::new()),
        })
    }

    /// The CA certificate as PEM.
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// A certificate for `host`, signed by this CA. Cached per host.
    pub fn leaf_for(&self, host: &str) -> io::Result<Arc<CertifiedKey>> {
        let mut leaves = self.leaves.lock().expect("leaf cache poisoned");
        if let Some(leaf) = leaves.get(host) {
            return Ok(leaf.clone());
        }

        let mut params = CertificateParams::new(vec![host.to_string()]).map_err(invalid)?;
        params.distinguished_name.push(DnType::CommonName, host);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        // rcgen derives the serial from the public key, which every leaf
        // shares; clients reject two certificates with one serial.
        params.serial_number = Some(SerialNumber::from_slice(&rand::random::<[u8; 16]>()));
        // Short-lived, since it is minted on demand: some clients refuse a
        // server certificate valid for longer than about two years.
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(1);
        params.not_after = now + time::Duration::days(30);

        let cert = params
            .signed_by(&self.leaf_key, &self.issuer)
            .map_err(invalid)?;
        let der = Zeroizing::new(self.leaf_key.serialize_der());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.as_slice()));
        let signing_key = any_supported_type(&key).map_err(invalid)?;
        let leaf = Arc::new(CertifiedKey::new(
            vec![cert.der().clone(), self.cert_der.clone()],
            signing_key,
        ));
        leaves.insert(host.to_string(), leaf.clone());
        Ok(leaf)
    }

    /// Write the public roots plus this CA to `path`, as PEM.
    ///
    /// `SSL_CERT_FILE` replaces an OpenSSL client's system bundle rather than
    /// adding to it, so a file holding only this CA would make every host the
    /// proxy does not intercept untrusted.
    ///
    /// Written atomically via a temp file in the same directory so concurrent
    /// `enveil run --proxy` launches (e.g. an MCP host starting several
    /// servers at once) never observe a half-written bundle.
    pub fn write_bundle(&self, path: &Path) -> io::Result<()> {
        let mut bundle = String::new();
        for root in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
            bundle.push_str(&der_to_pem(root));
        }
        bundle.push_str(&self.cert_pem);
        write_private(path, &bundle)
    }
}

/// The CA's parameters. Fixed, so a key loaded from disk yields the same
/// issuer name the stored certificate carries.
fn ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, CA_NAME);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params
}

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

fn der_to_pem(der: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).expect("base64 is ascii"));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

fn pem_to_der(pem: &str) -> io::Result<CertificateDer<'static>> {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(body.trim())
        .map_err(invalid)?;
    Ok(CertificateDer::from(der))
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)
}

/// Write a file only its owner can read, atomically via a temp file in the
/// same directory so a crash or concurrent writer never leaves a partial file.
fn write_private(path: &Path, contents: &str) -> io::Result<()> {
    use std::io::Write;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ca_survives_a_reload_and_keeps_its_key_private() {
        let dir = std::env::temp_dir().join(format!("enveil-ca-{}", rand::random::<u64>()));
        let first = Ca::load_or_create(&dir).unwrap();
        let second = Ca::load_or_create(&dir).unwrap();
        assert_eq!(first.cert_pem(), second.cert_pem());
        assert!(second.leaf_for("api.example.test").is_ok());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&dir), 0o700);
            assert_eq!(mode(&dir.join("ca.key")), 0o600);
        }

        let bundle = dir.join("bundle.pem");
        second.write_bundle(&bundle).unwrap();
        let text = std::fs::read_to_string(&bundle).unwrap();
        assert!(text.ends_with(second.cert_pem()));
        assert!(text.matches("BEGIN CERTIFICATE").count() > 100);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn concurrent_bundle_writes_leave_a_complete_file() {
        let dir = std::env::temp_dir().join(format!("enveil-ca-conc-{}", rand::random::<u64>()));
        let ca = Arc::new(Ca::load_or_create(&dir).unwrap());
        let bundle = Arc::new(dir.join("bundle.pem"));

        let handles: Vec<_> = (0..8)
            .map(|_| {
                let ca = ca.clone();
                let bundle = bundle.clone();
                std::thread::spawn(move || {
                    for _ in 0..5 {
                        ca.write_bundle(&bundle).unwrap();
                        let text = std::fs::read_to_string(&*bundle).unwrap();
                        assert!(text.ends_with(ca.cert_pem()));
                        assert!(text.matches("BEGIN CERTIFICATE").count() > 100);
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
