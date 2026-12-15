//! Secret storage for TermQuorum.
//!
//! * [`OsStore`]: the operating system's credential store through the
//!   `keyring` crate: Windows Credential Manager, macOS Keychain, or the
//!   Secret Service on Linux.
//! * [`MemoryStore`]: an in-process store for tests and for runs where no OS
//!   store is available (secrets then last only as long as the process).
//! * [`protected_file`]: key files. On Windows the contents are encrypted with
//!   DPAPI for the current user before they are written; on Unix the file is
//!   created with mode 0600 in a 0700 directory.
//!
//! TermQuorum never writes passwords into its own configuration files. Host
//! profiles reference a credential by account name only.

pub mod protected_file;

use std::collections::HashMap;

use parking_lot::Mutex;
use zeroize::Zeroizing;

/// Service name under which TermQuorum stores secrets.
pub const SERVICE: &str = "TermQuorum";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("the credential store is not available: {0}")]
    Unavailable(String),
    #[error("credential store error: {0}")]
    Platform(String),
}

pub trait SecretStore: Send + Sync {
    fn set(&self, account: &str, secret: &str) -> Result<(), StoreError>;
    fn get(&self, account: &str) -> Result<Option<Zeroizing<String>>, StoreError>;
    /// Returns true if a credential was removed.
    fn delete(&self, account: &str) -> Result<bool, StoreError>;
    fn backend_name(&self) -> &'static str;
}

/// The OS credential store.
#[derive(Debug, Default)]
pub struct OsStore;

impl OsStore {
    fn entry(account: &str) -> Result<keyring::Entry, StoreError> {
        keyring::Entry::new(SERVICE, account).map_err(map_err)
    }

    /// Reports whether the platform store could be initialized.
    pub fn check() -> Result<(), StoreError> {
        match keyring::Entry::store_status() {
            Ok(()) => Ok(()),
            Err(e) => Err(StoreError::Unavailable(e.to_string())),
        }
    }
}

fn map_err(e: keyring::Error) -> StoreError {
    match e {
        keyring::Error::NoStorageAccess(_) => StoreError::Unavailable(e.to_string()),
        other => StoreError::Platform(other.to_string()),
    }
}

impl SecretStore for OsStore {
    fn set(&self, account: &str, secret: &str) -> Result<(), StoreError> {
        Self::entry(account)?.set_password(secret).map_err(map_err)
    }

    fn get(&self, account: &str) -> Result<Option<Zeroizing<String>>, StoreError> {
        match Self::entry(account)?.get_password() {
            Ok(s) => Ok(Some(Zeroizing::new(s))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(map_err(e)),
        }
    }

    fn delete(&self, account: &str) -> Result<bool, StoreError> {
        match Self::entry(account)?.delete_credential() {
            Ok(()) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(e) => Err(map_err(e)),
        }
    }

    fn backend_name(&self) -> &'static str {
        if cfg!(windows) {
            "windows-credential-manager"
        } else if cfg!(target_os = "macos") {
            "macos-keychain"
        } else {
            "secret-service"
        }
    }
}

/// Secrets held in process memory only.
#[derive(Default)]
pub struct MemoryStore {
    items: Mutex<HashMap<String, Zeroizing<String>>>,
}

impl std::fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryStore").field("len", &self.items.lock().len()).finish()
    }
}

impl SecretStore for MemoryStore {
    fn set(&self, account: &str, secret: &str) -> Result<(), StoreError> {
        self.items.lock().insert(account.to_string(), Zeroizing::new(secret.to_string()));
        Ok(())
    }

    fn get(&self, account: &str) -> Result<Option<Zeroizing<String>>, StoreError> {
        Ok(self.items.lock().get(account).cloned())
    }

    fn delete(&self, account: &str) -> Result<bool, StoreError> {
        Ok(self.items.lock().remove(account).is_some())
    }

    fn backend_name(&self) -> &'static str {
        "memory"
    }
}

/// Account name used for a host's password.
pub fn host_password_account(host_name: &str) -> String {
    format!("host:{host_name}:password")
}

/// Account name used for a host key's passphrase.
pub fn host_key_passphrase_account(host_name: &str) -> String {
    format!("host:{host_name}:key-passphrase")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_store_round_trip() {
        let s = MemoryStore::default();
        assert!(s.get("a").unwrap().is_none());
        s.set("a", "secret").unwrap();
        assert_eq!(s.get("a").unwrap().unwrap().as_str(), "secret");
        assert!(s.delete("a").unwrap());
        assert!(!s.delete("a").unwrap());
        assert!(!format!("{s:?}").contains("secret"));
    }

    #[test]
    fn account_names() {
        assert_eq!(host_password_account("web1"), "host:web1:password");
        assert_eq!(host_key_passphrase_account("web1"), "host:web1:key-passphrase");
    }
}
