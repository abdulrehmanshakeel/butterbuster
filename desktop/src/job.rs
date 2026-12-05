use std::io;
use std::process::Child;

/// RAII process-tree guard ensuring child browser processes never survive parent exit or crash.
///
/// On Windows, binds spawned processes to a Win32 Job Object configured with
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Even on `panic = "abort"` or forced termination,
/// the Windows kernel terminates every process in the job immediately when the handle closes.
pub struct JobGuard {
    #[cfg(windows)]
    handle: windows_sys::Win32::Foundation::HANDLE,
}

// SAFETY: Win32 Job Object handles are kernel objects safe to transfer/close across threads.
#[cfg(windows)]
unsafe impl Send for JobGuard {}
#[cfg(windows)]
unsafe impl Sync for JobGuard {}

impl JobGuard {
    /// Creates an OS process-tree guard (Win32 Job Object with `KILL_ON_JOB_CLOSE`).
    pub fn new() -> io::Result<Self> {
        #[cfg(windows)]
        {
            use std::mem::{size_of, zeroed};
            use std::ptr::null;
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::JobObjects::{
                CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            };

            // SAFETY: null security attributes and unnamed job object are valid Win32 inputs.
            let handle = unsafe { CreateJobObjectW(null(), null()) };
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }

            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

            let ok = unsafe {
                SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    (&raw const info).cast(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                unsafe {
                    CloseHandle(handle);
                }
                return Err(err);
            }

            Ok(Self { handle })
        }

        #[cfg(not(windows))]
        {
            Ok(Self {})
        }
    }

    /// Assigns `child` to the Job Object so it is killed automatically on parent exit/crash.
    pub fn assign(&self, child: &Child) -> io::Result<()> {
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;

            let proc_handle = child.as_raw_handle();
            // SAFETY: `self.handle` is a valid job handle and `proc_handle` belongs to `child`.
            let ok = unsafe { AssignProcessToJobObject(self.handle, proc_handle.cast()) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        #[cfg(not(windows))]
        {
            let _ = child;
            Ok(())
        }
    }

    /// Explicitly terminates all child processes currently assigned to this Job Object.
    pub fn terminate_all(&self) {
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::JobObjects::TerminateJobObject;
            // SAFETY: `self.handle` remains valid until `Drop`.
            unsafe {
                TerminateJobObject(self.handle, 1);
            }
        }
    }
}

impl Drop for JobGuard {
    fn drop(&mut self) {
        self.terminate_all();
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            // SAFETY: `self.handle` was created by `CreateJobObjectW` and not yet closed.
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn job_guard_terminates_assigned_child_process_on_drop() {
        let mut child = {
            let guard = JobGuard::new().expect("CreateJobObjectW should succeed");
            #[cfg(windows)]
            let cmd = Command::new("cmd")
                .args(["/C", "ping -n 30 127.0.0.1 >nul"])
                .spawn()
                .expect("spawn child");
            #[cfg(not(windows))]
            let cmd = Command::new("sleep")
                .arg("30")
                .spawn()
                .expect("spawn child");

            guard.assign(&cmd).expect("assign child to job");
            cmd
            // `guard` drops here -> TerminateJobObject + CloseHandle must kill `child`
        };

        let status = child.wait().expect("child wait should finish after kill");
        assert!(!status.success() || cfg!(not(windows)));
    }
}
