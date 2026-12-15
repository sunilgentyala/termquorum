//! The audit signing key.

use std::path::Path;

use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::SIGNATURE_CONTEXT;

pub struct AuditSigner {
    key: SigningKey,
}

impl std::fmt::Debug for AuditSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditSigner").field("public_key", &self.public_key_hex()).finish()
    }
}

impl AuditSigner {
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|e| anyhow::anyhow!("random number generator failed: {e}"))?;
        Ok(Self { key: SigningKey::from_bytes(&seed) })
    }

    /// Loads the key from `path`, creating it if the file does not exist.
    /// The file is protected with DPAPI on Windows and mode 0600 on Unix.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        if path.exists() {
            let bytes = termquorum_credentials::protected_file::read(path)?;
            if bytes.len() != 32 {
                bail!("{} does not hold a 32-byte Ed25519 seed", path.display());
            }
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(&bytes);
            return Ok(Self { key: SigningKey::from_bytes(&seed) });
        }
        let s = Self::generate()?;
        let seed = Zeroizing::new(s.key.to_bytes());
        termquorum_credentials::protected_file::write(path, seed.as_ref())
            .with_context(|| format!("store audit key at {}", path.display()))?;
        Ok(s)
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.key.verifying_key().to_bytes())
    }

    /// Signs an event hash (lowercase hex).
    pub fn sign_hash(&self, hash_hex: &str) -> String {
        let msg = format!("{SIGNATURE_CONTEXT}{hash_hex}");
        hex::encode(self.key.sign(msg.as_bytes()).to_bytes())
    }
}

/// Short identifier for a public key: first 16 hex digits of its SHA-256.
pub fn key_id(public_key_hex: &str) -> String {
    let d = Sha256::digest(public_key_hex.as_bytes());
    hex::encode(d)[..16].to_string()
}

pub fn parse_public_key(public_key_hex: &str) -> Result<VerifyingKey> {
    let bytes = hex::decode(public_key_hex.trim()).context("public key is not hex")?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| anyhow::anyhow!("public key must be 32 bytes"))?;
    VerifyingKey::from_bytes(&arr).map_err(|e| anyhow::anyhow!("invalid Ed25519 public key: {e}"))
}

/// Checks a signature produced by [`AuditSigner::sign_hash`].
pub fn verify_hash_signature(key: &VerifyingKey, hash_hex: &str, signature_hex: &str) -> bool {
    let Ok(sig_bytes) = hex::decode(signature_hex) else { return false };
    let Ok(sig) = Signature::from_slice(&sig_bytes) else { return false };
    let msg = format!("{SIGNATURE_CONTEXT}{hash_hex}");
    key.verify_strict(msg.as_bytes(), &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let s = AuditSigner::generate().unwrap();
        let pk = parse_public_key(&s.public_key_hex()).unwrap();
        let h = "ab".repeat(32);
        let sig = s.sign_hash(&h);
        assert!(verify_hash_signature(&pk, &h, &sig));
        assert!(!verify_hash_signature(&pk, &"cd".repeat(32), &sig));
        let other = AuditSigner::generate().unwrap();
        assert!(!verify_hash_signature(&parse_public_key(&other.public_key_hex()).unwrap(), &h, &sig));
        assert!(!verify_hash_signature(&pk, &h, "zz"));
    }

    #[test]
    fn key_persists() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.key");
        let a = AuditSigner::load_or_create(&p).unwrap();
        let b = AuditSigner::load_or_create(&p).unwrap();
        assert_eq!(a.public_key_hex(), b.public_key_hex());
        assert_eq!(key_id(&a.public_key_hex()).len(), 16);
    }
}
