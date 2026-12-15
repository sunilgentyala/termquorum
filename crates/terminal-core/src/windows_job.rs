//! Windows Job Objects.
//!
//! A session's processes are placed in a job created with
//! `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, so when the daemon ends the session
//! (or the daemon itself exits) the whole process tree ends with it.
//! Reference: <https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects>

use std::io;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectExtendedLimitInformation, SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE};

pub struct Job {
    handle: HANDLE,
}

// The handle is owned exclusively by this value and job handles may be used
// from any thread.
unsafe impl Send for Job {}
unsafe impl Sync for Job {}

impl Job {
    pub fn create_kill_on_close() -> io::Result<Self> {
        // SAFETY: null attributes and null name create an unnamed job with a
        // default security descriptor.
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = Self { handle };
        // SAFETY: zeroed is a valid value for this plain C struct.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: pointer and size describe `info`, which outlives the call.
        let ok = unsafe {
            SetInformationJobObject(
                job.handle,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const core::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    pub fn assign_pid(&self, pid: u32) -> io::Result<()> {
        // SAFETY: OpenProcess returns null on failure, which is checked.
        let process = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
        if process.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: both handles are valid for the duration of the call.
        let ok = unsafe { AssignProcessToJobObject(self.handle, process) };
        let err = if ok == 0 { Some(io::Error::last_os_error()) } else { None };
        // SAFETY: `process` was opened above and is closed exactly once.
        unsafe { CloseHandle(process) };
        match err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        // SAFETY: the handle was created by CreateJobObjectW and is closed
        // exactly once. Closing the last handle ends every process in the job.
        unsafe { CloseHandle(self.handle) };
    }
}
