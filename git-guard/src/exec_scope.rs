//! Scope-target resolution for the real-Git exec (REQ-GGUARD-213, S4).

#[cfg(feature = "capability-mode")]
use std::ffi::OsString;
#[cfg(feature = "capability-mode")]
use std::path::PathBuf;

#[cfg(feature = "capability-mode")]
use crate::args::ArgState;

/// Resolve the directory an `init` or `clone` will create, so the scope
/// decision is made on the caller-chosen **target** rather than on the cwd
/// repo. Running `git init /tmp/x` from inside the workspace must not grant
/// the Git identity access to `/tmp/x`.
///
/// Returns None for any other subcommand, or when no target can be determined.
#[cfg(feature = "capability-mode")]
pub(crate) fn init_clone_target(argv_os: &[OsString], state: Option<&ArgState>) -> Option<PathBuf> {
    let sub = state?.subcommand.as_deref()?;
    if sub != "init" && sub != "clone" {
        return None;
    }
    let mut positionals: Vec<PathBuf> = Vec::new();
    let mut after_sub = false;
    let mut skip_next = false;
    for arg in argv_os.iter().skip(1) {
        let bytes = arg.as_encoded_bytes();
        if !after_sub {
            if bytes == sub.as_bytes() {
                after_sub = true;
            }
            continue;
        }
        if skip_next {
            skip_next = false;
            continue;
        }
        if bytes.starts_with(b"-") {
            // Flags that consume a separate operand. `--flag=value` does not.
            if !bytes.contains(&b'=')
                && matches!(
                    bytes,
                    b"--template"
                        | b"--separate-git-dir"
                        | b"--reference"
                        | b"-o"
                        | b"--origin"
                        | b"-b"
                        | b"--branch"
                        | b"--depth"
                        | b"--config"
                        | b"-c"
                )
            {
                skip_next = true;
            }
            continue;
        }
        positionals.push(PathBuf::from(arg));
    }
    let target = match sub {
        "init" => positionals.first().cloned(),
        "clone" => positionals.get(1).cloned().or_else(|| {
            positionals.first().and_then(|repo| {
                let name = repo.file_name()?.to_str()?;
                Some(PathBuf::from(name.strip_suffix(".git").unwrap_or(name)))
            })
        }),
        _ => None,
    }?;
    Some(if target.is_absolute() {
        target
    } else {
        std::env::current_dir().ok()?.join(target)
    })
}
