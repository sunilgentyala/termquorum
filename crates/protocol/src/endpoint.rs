//! Creating and connecting to the daemon's local endpoint.
//!
//! Windows: a named pipe whose security descriptor grants access only to the
//! current user's SID and SYSTEM, with remote clients rejected (interprocess
//! sets `PIPE_REJECT_REMOTE_CLIENTS` by default).
//! Unix: a socket file inside a `0700` runtime directory, plus a peer UID
//! check on every accepted connection.

use crate::Paths;
pub use interprocess::local_socket::tokio::{Listener, Stream};
use interprocess::local_socket::{ListenerOptions, tokio::prelude::*};

/// Create the listening endpoint for the daemon.
pub fn listen(paths: &Paths) -> std::io::Result<Listener> {
    #[cfg(unix)]
    {
        use interprocess::local_socket::{GenericFilePath, ToFsName};
        let path = paths.socket_path();
        crate::paths::ensure_private_dir(&paths.runtime_dir)?;
        let name = path.clone().to_fs_name::<GenericFilePath>()?;
        #[allow(unused_mut)]
        let mut opts = ListenerOptions::new().name(name).try_overwrite(true);
        #[cfg(target_os = "linux")]
        {
            use interprocess::os::unix::local_socket::ListenerOptionsExt;
            opts = opts.mode(0o600);
        }
        opts.create_tokio()
    }
    #[cfg(windows)]
    {
        use interprocess::local_socket::{GenericNamespaced, ToNsName};
        use interprocess::os::windows::local_socket::ListenerOptionsExt;
        use interprocess::os::windows::security_descriptor::SecurityDescriptor;
        let sid = windows_sid::current_user_sid()?;
        // Protected DACL: full access for SYSTEM and the current user only.
        let sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;{sid})");
        let wide = widestring::U16CString::from_str(&sddl).map_err(|e| std::io::Error::other(e.to_string()))?;
        let sd = SecurityDescriptor::deserialize(&wide)?;
        let name = paths.pipe_name().to_ns_name::<GenericNamespaced>()?;
        ListenerOptions::new().name(name).security_descriptor(sd).create_tokio()
    }
}

/// Connect to the daemon's endpoint.
pub async fn connect(paths: &Paths) -> std::io::Result<Stream> {
    #[cfg(unix)]
    {
        use interprocess::local_socket::{GenericFilePath, ToFsName};
        let name = paths.socket_path().to_fs_name::<GenericFilePath>()?;
        Stream::connect(name).await
    }
    #[cfg(windows)]
    {
        use interprocess::local_socket::{GenericNamespaced, ToNsName};
        let name = paths.pipe_name().to_ns_name::<GenericNamespaced>()?;
        Stream::connect(name).await
    }
}

/// On Unix, reject peers running as a different user. On Windows the pipe's
/// DACL already restricts access, so this always succeeds.
pub fn check_peer(stream: &Stream) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use interprocess::local_socket::traits::StreamCommon;
        let creds = stream.peer_creds()?;
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        match creds.euid() {
            Some(uid) if uid == me => Ok(()),
            Some(uid) => {
                Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, format!("peer uid {uid} does not match daemon uid {me}")))
            }
            None => Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "peer uid unavailable")),
        }
    }
    #[cfg(windows)]
    {
        let _ = stream;
        Ok(())
    }
}

#[cfg(windows)]
pub mod windows_sid {
    //! Look up the current user's SID as an SDDL string.
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    pub fn current_user_sid() -> std::io::Result<String> {
        // SAFETY: standard token query sequence; every handle and buffer is
        // checked and released on all paths.
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut needed: u32 = 0;
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
            if needed == 0 {
                let e = std::io::Error::last_os_error();
                CloseHandle(token);
                return Err(e);
            }
            let mut buf = vec![0u8; needed as usize];
            if GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), needed, &mut needed) == 0 {
                let e = std::io::Error::last_os_error();
                CloseHandle(token);
                return Err(e);
            }
            CloseHandle(token);
            let user = &*(buf.as_ptr() as *const TOKEN_USER);
            let mut wide: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(user.User.Sid, &mut wide) == 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut len = 0usize;
            while *wide.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(wide, len));
            LocalFree(wide.cast());
            Ok(s)
        }
    }
}
