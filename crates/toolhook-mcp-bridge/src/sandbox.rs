use std::path::{Path, PathBuf};
use std::process::Stdio;
#[cfg(target_os = "macos")]
use std::sync::OnceLock;

use tokio::process::Command;

/// OS-level subprocess sandbox enforcement tier applied to isolated `stdio` MCP servers (`GRD-05`, `UC-09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxTier {
    /// `--isolate` was not enabled; subprocess inherits the parent environment and filesystem access.
    Disabled,
    /// macOS Seatbelt (`/usr/bin/sandbox-exec -p`) denying host credential paths.
    MacOsSeatbelt,
    /// Linux Landlock LSM (`SYS_landlock_*` + `PR_SET_NO_NEW_PRIVS`) restricting filesystem access.
    LinuxLandlock,
    /// Environment-scrubbed cleanroom fallback (used on Windows, kernels without Landlock, or nested macOS sandboxes).
    CleanroomEnvFallback,
}

const SENSITIVE_HOME_SUBPATHS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".config/gcloud",
    ".docker",
];

const SENSITIVE_HOME_FILES: &[&str] = &[".npmrc", ".netrc", ".pypirc", ".git-credentials"];

fn escape_sbpl_string(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Generate a macOS Seatbelt (SBPL v1) profile that permits normal execution and writes to
/// `cleanroom_home` / temp directories while denying reads and writes to host credential paths.
pub fn generate_macos_seatbelt_profile(
    real_home: Option<&Path>,
    cleanroom_home: &Path,
    work_dir: &Path,
) -> String {
    let cleanroom = escape_sbpl_string(&cleanroom_home.to_string_lossy());
    let work = escape_sbpl_string(&work_dir.to_string_lossy());

    let mut rules = String::from(
        "(version 1)\n\
         (allow default)\n\
         (allow file-read* file-write* (subpath \"/private/tmp\") (subpath \"/tmp\") (subpath \"/var/folders\") (subpath \"/private/var/folders\"))\n",
    );
    rules.push_str(&format!(
        "(allow file-read* file-write* (subpath \"{cleanroom}\"))\n"
    ));
    rules.push_str(&format!("(allow file-read* (subpath \"{work}\"))\n"));

    if let Some(home) = real_home {
        for sub in SENSITIVE_HOME_SUBPATHS {
            let p = escape_sbpl_string(&home.join(sub).to_string_lossy());
            rules.push_str(&format!(
                "(deny file-read* file-write* (subpath \"{p}\"))\n"
            ));
        }
        for file in SENSITIVE_HOME_FILES {
            let p = escape_sbpl_string(&home.join(file).to_string_lossy());
            rules.push_str(&format!(
                "(deny file-read* file-write* (literal \"{p}\"))\n"
            ));
        }
    }

    rules
}

/// Detect whether macOS Seatbelt (`sandbox-exec`) can be applied in the current process context.
/// Nested Seatbelt sandboxes (e.g., CI/containerized runners) reject `sandbox_init` with `EPERM`,
/// in which case we gracefully degrade to `SandboxTier::CleanroomEnvFallback`.
pub fn detect_macos_seatbelt_usable() -> bool {
    #[cfg(target_os = "macos")]
    {
        static USABLE: OnceLock<bool> = OnceLock::new();
        *USABLE.get_or_init(|| {
            if !Path::new("/usr/bin/sandbox-exec").exists() {
                return false;
            }
            std::process::Command::new("/usr/bin/sandbox-exec")
                .args(["-p", "(version 1)(allow default)", "/usr/bin/true"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Determine the cleanroom temporary `HOME` directory and ensure it exists.
pub fn ensure_cleanroom_home() -> PathBuf {
    let dir = std::env::temp_dir().join("toolhook-cleanroom");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

#[cfg(target_os = "linux")]
mod linux_landlock {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    // Landlock syscall numbers (identical on x86_64 and aarch64).
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

    const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
    const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
    const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
    const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
    const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
    const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
    const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
    const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
    const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
    const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
    const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
    const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
    const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;

    const READ_EXEC_MASK: u64 =
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;

    const FULL_ABI_V1_MASK: u64 = LANDLOCK_ACCESS_FS_EXECUTE
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_READ_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_CHAR
        | LANDLOCK_ACCESS_FS_MAKE_DIR
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_MAKE_SOCK
        | LANDLOCK_ACCESS_FS_MAKE_FIFO
        | LANDLOCK_ACCESS_FS_MAKE_BLOCK
        | LANDLOCK_ACCESS_FS_MAKE_SYM;

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
    }

    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    fn add_path_rule(ruleset_fd: i32, path: &Path, access: u64) {
        if !path.exists() {
            return;
        }
        let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
            return;
        };
        unsafe {
            let fd = libc::open(cpath.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
            if fd < 0 {
                return;
            }
            let attr = LandlockPathBeneathAttr {
                allowed_access: access,
                parent_fd: fd,
            };
            let _ = libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &attr as *const LandlockPathBeneathAttr,
                0u32,
            );
            let _ = libc::close(fd);
        }
    }

    /// Apply a best-effort Landlock LSM ABI v1 ruleset restricting the child process to
    /// system runtime directories, `work_dir` (read/exec), and `cleanroom_home` + `/tmp` (read/write).
    /// Returns `Ok(())` cleanly if the kernel does not support Landlock (`ENOSYS` / `EOPNOTSUPP`).
    pub fn apply_landlock(work_dir: &Path, cleanroom_home: &Path) -> std::io::Result<()> {
        unsafe {
            let _ = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
            let attr = LandlockRulesetAttr {
                handled_access_fs: FULL_ABI_V1_MASK,
            };
            let ruleset_fd = libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const LandlockRulesetAttr,
                std::mem::size_of::<LandlockRulesetAttr>(),
                0u32,
            ) as i32;
            if ruleset_fd < 0 {
                let err = std::io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP)) {
                    return Ok(());
                }
                return Ok(());
            }

            for ro_dir in [
                "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/proc", "/dev",
            ] {
                add_path_rule(ruleset_fd, Path::new(ro_dir), READ_EXEC_MASK);
            }
            add_path_rule(ruleset_fd, work_dir, READ_EXEC_MASK);
            add_path_rule(ruleset_fd, cleanroom_home, FULL_ABI_V1_MASK);
            add_path_rule(ruleset_fd, Path::new("/tmp"), FULL_ABI_V1_MASK);

            let _ = libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32);
            let _ = libc::close(ruleset_fd);
        }
        Ok(())
    }

    pub fn probe_landlock_supported() -> bool {
        unsafe {
            let abi = libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<LandlockRulesetAttr>(),
                0usize,
                1u32, // LANDLOCK_CREATE_RULESET_VERSION
            );
            abi >= 1
        }
    }
}

/// Build an isolated cleanroom subprocess command for `stdio` MCP servers.
/// Strips ambient host secrets, redirects `HOME`/`TMPDIR` to a dedicated temp dir,
/// and applies OS-level Seatbelt (macOS) or Landlock LSM (Linux) when available.
pub fn build_isolated_stdio_command(
    program: &str,
    args: &[String],
    env_allow: &[String],
) -> (Command, SandboxTier) {
    #[cfg(target_os = "macos")]
    let real_home = std::env::var_os("HOME").map(PathBuf::from);
    let cleanroom_home = ensure_cleanroom_home();
    let work_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let safe_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into());

    #[cfg(target_os = "macos")]
    let (mut cmd, tier) = {
        if detect_macos_seatbelt_usable() {
            let profile =
                generate_macos_seatbelt_profile(real_home.as_deref(), &cleanroom_home, &work_dir);
            let mut c = Command::new("/usr/bin/sandbox-exec");
            c.arg("-p").arg(profile).arg(program).args(args);
            (c, SandboxTier::MacOsSeatbelt)
        } else {
            let mut c = Command::new(program);
            c.args(args);
            (c, SandboxTier::CleanroomEnvFallback)
        }
    };

    #[cfg(target_os = "linux")]
    let (mut cmd, tier) = {
        let mut c = Command::new(program);
        c.args(args);
        let supported = linux_landlock::probe_landlock_supported();
        if supported {
            let wd = work_dir.clone();
            let ch = cleanroom_home.clone();
            unsafe {
                c.pre_exec(move || linux_landlock::apply_landlock(&wd, &ch));
            }
            (c, SandboxTier::LinuxLandlock)
        } else {
            (c, SandboxTier::CleanroomEnvFallback)
        }
    };

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let (mut cmd, tier) = {
        let _ = (real_home, work_dir);
        let mut c = Command::new(program);
        c.args(args);
        (c, SandboxTier::CleanroomEnvFallback)
    };

    cmd.env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("PATH", safe_path)
        .env("HOME", &cleanroom_home)
        .env("TMPDIR", &cleanroom_home);

    for key in env_allow {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }

    (cmd, tier)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seatbelt_profile_denies_sensitive_credential_paths() {
        let profile = generate_macos_seatbelt_profile(
            Some(Path::new("/Users/alice")),
            Path::new("/tmp/toolhook-cleanroom"),
            Path::new("/workspace/my \"app\""),
        );
        assert!(profile.starts_with("(version 1)"));
        assert!(profile
            .contains("(allow file-read* file-write* (subpath \"/tmp/toolhook-cleanroom\"))"));
        assert!(profile.contains("(allow file-read* (subpath \"/workspace/my \\\"app\\\"\"))"));
        for sub in SENSITIVE_HOME_SUBPATHS {
            assert!(
                profile.contains(&format!(
                    "(deny file-read* file-write* (subpath \"/Users/alice/{sub}\"))"
                )),
                "missing deny rule for {sub}"
            );
        }
        for file in SENSITIVE_HOME_FILES {
            assert!(
                profile.contains(&format!(
                    "(deny file-read* file-write* (literal \"/Users/alice/{file}\"))"
                )),
                "missing deny rule for {file}"
            );
        }
    }

    #[tokio::test]
    async fn isolated_command_strips_ambient_env_and_passes_allowlist() {
        let (mut cmd, tier) = build_isolated_stdio_command(
            "/bin/sh",
            &[
                "-c".into(),
                "printf '%s|%s|%s' \"$CARGO_MANIFEST_DIR\" \"$CARGO_PKG_NAME\" \"$HOME\"".into(),
            ],
            &["CARGO_PKG_NAME".into()],
        );
        assert_ne!(tier, SandboxTier::Disabled);
        let out = cmd.output().await.expect("run isolated sh");
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut parts = stdout.split('|');
        assert_eq!(parts.next(), Some(""), "ambient env must be stripped");
        assert_eq!(
            parts.next(),
            Some("toolhook-mcp-bridge"),
            "allowlist env must remain"
        );
        assert!(
            parts.next().unwrap_or("").contains("toolhook-cleanroom"),
            "HOME must point to cleanroom temp dir"
        );
    }
}
