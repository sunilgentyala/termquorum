//! Files that hold key material.
//!
//! Windows: the bytes are encrypted with DPAPI (`CryptProtectData`, current
//! user scope) and written with a short header. Only the same Windows user on
//! the same machine can decrypt them, unless roaming credentials are in use.
//! Unix: the bytes are written unencrypted to a file with mode 0600 inside a
//! directory with mode 0700. Anyone with the user's privileges, or root, can
//! read them. This is documented in the threat model.

use std::path::Path;

use anyhow::{Context, Result, bail};
use zeroize::Zeroizing;

#[cfg(windows)]
const MAGIC: &[u8] = b"TQDPAPI1";

/// Writes `data` so that only the current user can read it back.
pub fn write(path: &Path, data: &[u8]) -> Result<()> {
    #[cfg(windows)]
    {
        let mut out = MAGIC.to_vec();
        out.extend(dpapi::protect(data)?);
        termquorum_protocol::paths::write_private_file(path, &out).with_context(|| format!("write {}", path.display()))
    }
    #[cfg(not(windows))]
    {
        termquorum_protocol::paths::write_private_file(path, data).with_context(|| format!("write {}", path.display()))
    }
}

/// Reads a file written by [`write`].
pub fn read(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let raw = Zeroizing::new(std::fs::read(path).with_context(|| format!("read {}", path.display()))?);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = std::fs::metadata(path)?.mode() & 0o777;
        if mode & 0o077 != 0 {
            bail!("{} is readable by other users (mode {:o}); refusing to use it", path.display(), mode);
        }
    }
    #[cfg(windows)]
    {
        if !raw.starts_with(MAGIC) {
            bail!("{} is not a DPAPI-protected TermQuorum key file", path.display());
        }
        return Ok(Zeroizing::new(dpapi::unprotect(&raw[MAGIC.len()..])?));
    }
    #[allow(unreachable_code)]
    {
        if raw.is_empty() {
            bail!("{} is empty", path.display());
        }
        Ok(raw)
    }
}

#[cfg(windows)]
mod dpapi {
    use anyhow::{Result, bail};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData};

    fn take(blob: CRYPT_INTEGER_BLOB) -> Vec<u8> {
        // SAFETY: the API allocated `cbData` bytes at `pbData` with LocalAlloc.
        let v = unsafe { std::slice::from_raw_parts(blob.pbData, blob.cbData as usize).to_vec() };
        // SAFETY: freeing the buffer the API allocated, exactly once.
        unsafe { LocalFree(blob.pbData as _) };
        v
    }

    pub fn protect(data: &[u8]) -> Result<Vec<u8>> {
        let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
        let mut output = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
        // SAFETY: all pointers are valid for the duration of the call.
        let ok = unsafe {
            CryptProtectData(
                &input,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            bail!("CryptProtectData failed: {}", std::io::Error::last_os_error());
        }
        Ok(take(output))
    }

    pub fn unprotect(data: &[u8]) -> Result<Vec<u8>> {
        let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
        let mut output = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
        // SAFETY: all pointers are valid for the duration of the call.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            bail!("CryptUnprotectData failed: {}", std::io::Error::last_os_error());
        }
        Ok(take(output))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k").join("key.bin");
        write(&p, b"0123456789abcdef").unwrap();
        assert_eq!(read(&p).unwrap().as_slice(), b"0123456789abcdef");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_world_readable_key() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("key.bin");
        write(&p, b"abc").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read(&p).is_err());
    }
}
