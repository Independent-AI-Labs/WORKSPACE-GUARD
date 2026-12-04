//! Private mount namespace giving the confined Git child an execable shell.
//!
//! Git's local transport spawns its server through an absolute `/bin/sh` with
//! `-c` (connect.c, `use_shell`), so no PATH or exec-path change can reach it. That
//! shell is the capability-bearing guard, and the confined `wsgit` identity has
//! an empty bounding set, so the kernel refuses execve with EPERM
//! (capabilities(7), "Safety checking for capability-dumb binaries").
//!
//! The child therefore unshares a mount namespace, makes it private so nothing
//! propagates to the host, and binds the capless exec client over the resolved
//! shell. The client recognises the local-transport command shape and forwards
//! it to the caller-domain parent as a brokered exec, so no shell runs in either
//! domain.
//!
//! The namespace is created in the CHILD, never the parent. The parent keeps the
//! real shell because it executes brokered hooks through `/bin/bash`, and a hook
//! that reaches for `sh` must find a working shell rather than a client with no
//! channel. The namespace dies with the child: no host mount, diversion or file
//! is changed, and there is nothing to uninstall.
//!
//! Split by responsibility: `prepare` runs in the parent and does every
//! allocating validation; `apply` runs after fork and issues three raw syscalls
//! through `linux_ffi`, satisfying the post-fork contract.

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::GuardError;

/// The capless exec client, installed by `guard_install_exec_client`. It carries
/// no file capability, which is exactly why the confined identity can exec it.
const CAPLESS_CLIENT: &str = "/usr/lib/git-core/git";
/// The shell Git's local transport execs by absolute path.
const SHELL_PATH: &str = "/bin/sh";

/// Validated paths for the child's bind. Built in the parent so the child does
/// no allocation, formatting or filesystem lookup after fork.
pub(crate) struct ShellView {
    source: CString,
    target: CString,
}

fn unavailable(msg: String) -> GuardError {
    GuardError::GuardUnavailable(msg)
}

/// A root-owned regular file. Both the client and the shell being covered are
/// guard-owned trust boundaries; a caller-writable one would let an agent choose
/// what the confined child execs.
fn root_regular_file(path: &Path) -> Result<fs::Metadata, GuardError> {
    let meta = fs::metadata(path).map_err(|e| {
        unavailable(format!(
            "{}: {e}; run sudo make deploy-guard",
            path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(unavailable(format!(
            "{} is not a regular file; run sudo make deploy-guard",
            path.display()
        )));
    }
    if meta.uid() != 0 {
        return Err(unavailable(format!(
            "{} is not root-owned (uid {}); run sudo make deploy-guard",
            path.display(),
            meta.uid()
        )));
    }
    Ok(meta)
}

/// Resolve the shell symlink to the file the kernel would actually exec.
/// `/bin/sh` is a symlink to `dash` and `/bin` is a symlink to `usr/bin`, so the
/// bind has to cover the resolved target rather than the link path.
fn shell_target() -> Result<PathBuf, GuardError> {
    let target = fs::canonicalize(SHELL_PATH)
        .map_err(|e| unavailable(format!("{SHELL_PATH}: {e}; run sudo make deploy-guard")))?;
    root_regular_file(&target)?;
    Ok(target)
}

fn cstring(path: &Path) -> Result<CString, GuardError> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        unavailable(format!(
            "{} contains a NUL byte; run sudo make deploy-guard",
            path.display()
        ))
    })
}

/// Validate both ends of the bind in the parent. Every failure names the
/// remediation command: a partial view would leave Git execing the guarded
/// shell, which is the defect this module exists to remove.
pub(crate) fn prepare() -> Result<ShellView, GuardError> {
    let client = Path::new(CAPLESS_CLIENT);
    root_regular_file(client)?;
    let target = shell_target()?;
    Ok(ShellView {
        source: cstring(client)?,
        target: cstring(&target)?,
    })
}

/// Create the private view. Called in the freshly forked child BEFORE the
/// capability drop, because `unshare` needs `CAP_SYS_ADMIN` and the drop empties
/// the bounding set and sets `no_new_privs`.
///
/// Async-signal-safe: three raw syscalls on pre-built C strings, no allocation.
/// A nonzero return from `mount(2)` is a failure, never an unreported no-op, so
/// the call itself is the proof the bind landed.
pub(crate) fn apply(view: &ShellView) -> Result<(), ()> {
    crate::linux_ffi::unshare_mount_ns().map_err(|_| ())?;
    crate::linux_ffi::mount_root_private().map_err(|_| ())?;
    crate::linux_ffi::bind_mount(&view.source, &view.target).map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::{prepare, root_regular_file, shell_target, SHELL_PATH};

    #[test]
    fn a_non_root_file_is_refused() {
        // A caller-writable file must never be bound over the shell: the trust
        // gate rejects it because it is not root-owned.
        let path = std::env::temp_dir().join(format!("guard-mountns-{}.probe", std::process::id()));
        fs::write(&path, b"probe").expect("write probe");
        let err = root_regular_file(&path).unwrap_err();
        fs::remove_file(&path).expect("remove probe");
        let msg = format!("{err}");
        assert!(msg.contains("not root-owned"), "unexpected: {msg}");
        assert!(msg.contains("deploy-guard"), "unexpected: {msg}");
    }

    #[test]
    fn a_missing_file_names_the_remediation() {
        let err = root_regular_file(Path::new("/nonexistent-guard-probe")).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("deploy-guard"), "unexpected: {msg}");
    }

    #[test]
    fn a_directory_is_not_a_regular_file() {
        let err = root_regular_file(Path::new("/")).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("not a regular file"), "unexpected: {msg}");
    }

    #[test]
    fn the_shell_resolves_to_the_file_the_kernel_execs() {
        // The bind covers a real file, never a link: mounting onto a symlink
        // path resolves through it and would cover something else.
        match shell_target() {
            Ok(p) => {
                assert!(p.is_absolute(), "{}", p.display());
                let meta = fs::symlink_metadata(&p).expect("target metadata");
                assert!(!meta.is_symlink(), "{}", p.display());
                assert!(meta.is_file(), "{}", p.display());
            }
            Err(e) => assert!(format!("{e}").contains(SHELL_PATH)),
        }
    }

    #[test]
    fn prepare_requires_the_installed_capless_client() {
        // Where the client is absent the guard must fail explicitly rather than
        // hand Git a shell it cannot exec. Where it is present, prepare succeeds
        // and yields the resolved shell target, not the symlink path.
        match prepare() {
            Ok(view) => {
                let target = view.target.to_string_lossy().into_owned();
                assert!(!target.is_empty());
                assert_ne!(target, SHELL_PATH);
                assert_eq!(view.source.to_string_lossy(), "/usr/lib/git-core/git");
            }
            Err(e) => {
                let msg = format!("{e}");
                assert!(msg.contains("deploy-guard"), "unexpected: {msg}");
            }
        }
    }
}
