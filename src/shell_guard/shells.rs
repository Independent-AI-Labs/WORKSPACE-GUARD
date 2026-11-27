//! Sealed real-shell selection for the guard personalities.
//!
//! `bash` always runs the sealed bash. `dash` always runs the sealed dash.
//! `sh` runs the sealed dash when the installer sealed one (the host's
//! `/bin/sh` is dash); otherwise `/bin/sh` is the guard installed over bash
//! and `sh` runs the sealed bash in POSIX mode (argv[0] `sh`).

use std::ffi::OsString;
use std::path::Path;

use crate::{SEALED_BASH, SEALED_DASH};

/// Personality name: basename of argv[0] with a login `-` stripped.
pub fn personality(args: &[OsString]) -> String {
    let name = args
        .first()
        .and_then(|arg| Path::new(arg).file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "bash".to_string());
    name.strip_prefix('-').map(str::to_string).unwrap_or(name)
}

/// Pure selection rule; `dash_sealed` reports whether the sealed dash exists.
pub fn select(name: &str, dash_sealed: bool) -> &'static str {
    match name {
        "dash" => SEALED_DASH,
        "sh" if dash_sealed => SEALED_DASH,
        _ => SEALED_BASH,
    }
}

pub fn real_shell(args: &[OsString]) -> &'static str {
    let dash_sealed = Path::new(SEALED_DASH).is_file();
    select(&personality(args), dash_sealed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(argv0: &str) -> Vec<OsString> {
        vec![
            OsString::from(argv0),
            OsString::from("-c"),
            OsString::from("true"),
        ]
    }

    #[test]
    fn personality_strips_path_and_login_dash() {
        assert_eq!(personality(&args("/usr/bin/bash")), "bash");
        assert_eq!(personality(&args("-sh")), "sh");
        assert_eq!(personality(&args("/bin/dash")), "dash");
        assert_eq!(personality(&[]), "bash");
    }

    #[test]
    fn bash_always_runs_sealed_bash() {
        assert_eq!(select("bash", true), SEALED_BASH);
        assert_eq!(select("bash", false), SEALED_BASH);
    }

    #[test]
    fn dash_always_runs_sealed_dash() {
        assert_eq!(select("dash", true), SEALED_DASH);
        assert_eq!(select("dash", false), SEALED_DASH);
    }

    #[test]
    fn sh_follows_the_sealed_dash_presence() {
        assert_eq!(select("sh", true), SEALED_DASH);
        assert_eq!(select("sh", false), SEALED_BASH);
    }

    #[test]
    fn unknown_names_run_sealed_bash() {
        assert_eq!(select("inline-scan", true), SEALED_BASH);
    }
}
