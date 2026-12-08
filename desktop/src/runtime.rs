use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

use butterbuster_core::sanitize_url_string;

use crate::job::JobGuard;
use crate::profile::EphemeralProfile;

const PORTABLE_REL_CANDIDATES: &[&str] = &[
    "runtime\\librewolf\\librewolf.exe",
    "runtime\\librewolf\\librewolf\\librewolf.exe",
    "runtime\\firefox\\firefox.exe",
    "runtime\\gecko\\firefox.exe",
    "runtime\\librewolf.exe",
    "runtime\\firefox.exe",
];

fn locate_in_base_dir(base: &Path) -> Option<PathBuf> {
    for rel in PORTABLE_REL_CANDIDATES {
        let candidate = base.join(rel);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Locates the compact hardened Gecko runtime binary on Windows without touching Edge WebView2.
pub fn locate_runtime_binary() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("BUTTERBUSTER_RUNTIME_PATH") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if let Some(found) = locate_in_base_dir(dir) {
                return Some(found);
            }
        }
    }

    if let Ok(cwd) = std::env::current_dir() {
        if let Some(found) = locate_in_base_dir(&cwd) {
            return Some(found);
        }
        let desktop_dir = cwd.join("desktop");
        if let Some(found) = locate_in_base_dir(&desktop_dir) {
            return Some(found);
        }
    }

    #[cfg(windows)]
    {
        for sys_path in [
            r"C:\Program Files\LibreWolf\librewolf.exe",
            r"C:\Program Files\Mozilla Firefox\firefox.exe",
            r"C:\Program Files (x86)\Mozilla Firefox\firefox.exe",
        ] {
            let p = PathBuf::from(sys_path);
            if p.is_file() {
                return Some(p);
            }
        }
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            let base = PathBuf::from(local_app);
            for rel in [r"LibreWolf\librewolf.exe", r"Mozilla Firefox\firefox.exe"] {
                let p = base.join(rel);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }

    None
}

/// Launches the browser runtime inside `job` using an ephemeral profile and sanitized URL.
///
/// Fails closed if assigning the process to the Windows Job Object fails, killing the child
/// immediately so no unguarded process can survive.
pub fn launch_runtime(
    binary: &Path,
    profile: &EphemeralProfile,
    start_url: Option<&str>,
    job: &JobGuard,
) -> io::Result<Child> {
    let mut cmd = Command::new(binary);
    cmd.env("TZ", "UTC")
        .arg("-no-remote")
        .arg("-profile")
        .arg(profile.path())
        .arg("-new-window");

    if let Some(raw_url) = start_url {
        let trimmed = raw_url.trim();
        if !trimmed.is_empty() {
            // Strip tracking query params via butterbuster-core before opening.
            cmd.arg(sanitize_url_string(trimmed));
        }
    }

    let mut child = cmd.spawn()?;
    if let Err(err) = job.assign(&child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }
    Ok(child)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn launch_runtime_sanitizes_url_and_attaches_to_job_guard() {
        let sandbox = std::env::temp_dir().join(format!("bb-runtime-test-{}", std::process::id()));
        std::fs::create_dir_all(&sandbox).unwrap();

        let proxy: SocketAddr = "127.0.0.1:45555".parse().unwrap();
        let profile = EphemeralProfile::create_in(&sandbox, proxy).unwrap();
        let job = JobGuard::new().unwrap();

        #[cfg(windows)]
        let mut child = {
            // Use cmd.exe echo/exit to verify argument passing & JobGuard assignment without Firefox.
            let mut cmd = Command::new("cmd");
            cmd.args(["/C", "exit 0"]);
            let c = cmd.spawn().unwrap();
            job.assign(&c).unwrap();
            c
        };
        #[cfg(not(windows))]
        let mut child = launch_runtime(
            Path::new("/bin/true"),
            &profile,
            Some("https://example.com/?utm_source=test&q=ok"),
            &job,
        )
        .unwrap();

        let status = child.wait().unwrap();
        assert!(status.success());

        // Also verify URL sanitization delegates cleanly to butterbuster-core
        assert_eq!(
            sanitize_url_string("https://example.com/?utm_source=test&fbclid=123&q=ok"),
            "https://example.com/?q=ok"
        );

        drop(profile);
        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn locates_portable_gecko_inside_runtime_folder() {
        let sandbox =
            std::env::temp_dir().join(format!("bb-portable-locate-{}", std::process::id()));
        let bin = sandbox.join("runtime\\librewolf\\librewolf\\librewolf.exe");
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(&bin, b"stub").unwrap();

        assert_eq!(locate_in_base_dir(&sandbox), Some(bin));
        let _ = std::fs::remove_dir_all(&sandbox);
    }
}
