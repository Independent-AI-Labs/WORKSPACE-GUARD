//! Local-transport shell lane for the capless exec client.
//!
//! Git's local transport spawns `git-upload-pack '<path>'` through an absolute
//! `/bin/sh` with `-c` (connect.c, `use_shell`). The guard binds this capless
//! client over that shell inside a private mount namespace, so the invocation
//! arrives here instead of reaching the capability-bearing guard the confined
//! identity cannot exec.
//!
//! The client recognises that one command shape and forwards it as an ordinary
//! brokered exec argv. No shell is run in either domain. The shape is matched
//! exactly: anything else is refused, because this client is not a shell and must
//! never become a general command channel. The parent still runs the full engine
//! on the forwarded argv, so policy is enforced there, not here.

use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};

/// The only programs Git's local transport asks a shell to run.
const HELPERS: [&str; 3] = ["git-upload-pack", "git-receive-pack", "git-upload-archive"];

/// True when argv names the shell the guard bound this client over. Dispatch is
/// on argv[0] so a `git -c key=value` invocation is never mistaken for a shell.
pub fn is_shell_argv(argv: &[OsString]) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    let name = std::path::Path::new(first)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    (name == "sh" || name == "dash") && argv.get(1).map(|a| a.as_bytes()) == Some(b"-c")
}

/// Translate a shell `-c` operand of the form `<helper> '<path>'` into the exec
/// argv `[helper, path]`.
///
/// Git passes the command string twice, once as `-c`'s operand and once as `$0`.
/// Both spellings are accepted; a fourth argument that differs from the command
/// is refused rather than ignored.
pub fn translate(argv: &[OsString]) -> Result<Vec<OsString>, String> {
    if argv.len() != 3 && argv.len() != 4 {
        return Err("local transport expects a shell -c command".into());
    }
    let cmd = argv[2].as_bytes();
    if argv.len() == 4 && argv[3].as_bytes() != cmd {
        return Err("local transport argv[0] does not match the command".into());
    }
    let (helper, quoted) = split_helper(cmd)?;
    let path = unquote(quoted)?;
    if path.is_empty() {
        return Err("local transport path is empty".into());
    }
    Ok(vec![OsString::from(helper), OsString::from_vec(path)])
}

/// Split the leading helper name from the single-quoted path operand.
fn split_helper(cmd: &[u8]) -> Result<(&'static str, &[u8]), String> {
    for helper in HELPERS {
        let mut prefix = helper.as_bytes().to_vec();
        prefix.push(b' ');
        if cmd.starts_with(&prefix) {
            return Ok((helper, &cmd[prefix.len()..]));
        }
    }
    Err("local transport command is not a Git transport helper".into())
}

/// Decode Git's `sq_quote_buf` output. The operand is wrapped in single quotes;
/// a literal quote or bang inside it is written as `'\''` or `'\!'`. Anything
/// else is refused: this is a decoder for one known format, not a shell parser.
fn unquote(quoted: &[u8]) -> Result<Vec<u8>, String> {
    if quoted.first() != Some(&b'\'') {
        return Err("local transport path is not single-quoted".into());
    }
    let mut out = Vec::new();
    let mut i = 1;
    let mut closed = false;
    while i < quoted.len() {
        if quoted[i] != b'\'' {
            out.push(quoted[i]);
            i += 1;
            continue;
        }
        if i + 1 == quoted.len() {
            closed = true;
            break;
        }
        if i + 3 < quoted.len()
            && quoted[i + 1] == b'\\'
            && quoted[i + 3] == b'\''
            && (quoted[i + 2] == b'\'' || quoted[i + 2] == b'!')
        {
            out.push(quoted[i + 2]);
            i += 4;
            continue;
        }
        return Err("local transport path has an unsupported quote escape".into());
    }
    if !closed {
        return Err("local transport path is not closed".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{is_shell_argv, translate};
    use std::ffi::OsString;

    fn argv(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    #[test]
    fn the_real_git_local_transport_command_is_translated() {
        // The exact shape measured from a traced Git clone, including the /.git
        // suffix Git appends for a worktree source.
        let cmd = "git-upload-pack '/srv/repo/.git'";
        let got = translate(&argv(&["/bin/sh", "-c", cmd, cmd])).expect("translate");
        assert_eq!(got, argv(&["git-upload-pack", "/srv/repo/.git"]));
    }

    #[test]
    fn a_path_with_a_space_survives_the_translation() {
        let cmd = "git-upload-pack '/srv/r space/.git'";
        let got = translate(&argv(&["/bin/sh", "-c", cmd])).expect("translate");
        assert_eq!(got, argv(&["git-upload-pack", "/srv/r space/.git"]));
    }

    #[test]
    fn a_path_with_a_quote_is_decoded_not_truncated() {
        // Measured Git output for a directory named r'quote.
        let cmd = "git-upload-pack '/srv/r'\\''quote/.git'";
        let got = translate(&argv(&["/bin/sh", "-c", cmd, cmd])).expect("translate");
        assert_eq!(got, argv(&["git-upload-pack", "/srv/r'quote/.git"]));
    }

    #[test]
    fn a_bang_escape_is_decoded() {
        let cmd = "git-upload-pack '/srv/r'\\!'x/.git'";
        let got = translate(&argv(&["/bin/sh", "-c", cmd])).expect("translate");
        assert_eq!(got, argv(&["git-upload-pack", "/srv/r!x/.git"]));
    }

    #[test]
    fn all_three_transport_helpers_are_accepted() {
        for helper in ["git-upload-pack", "git-receive-pack", "git-upload-archive"] {
            let cmd = format!("{helper} '/srv/repo.git'");
            let got = translate(&argv(&["/bin/sh", "-c", &cmd])).expect(helper);
            assert_eq!(got, argv(&[helper, "/srv/repo.git"]));
        }
    }

    #[test]
    fn an_arbitrary_command_is_refused() {
        // This client must never become a general command channel.
        for cmd in [
            "rm -rf /",
            "git-upload-pack /srv/repo",
            "git-upload-pack '/srv/repo' extra",
            "git-upload-pack '/srv/repo'; rm -rf /",
            "git-push '/srv/repo'",
            "curl http://example.invalid",
        ] {
            assert!(
                translate(&argv(&["/bin/sh", "-c", cmd])).is_err(),
                "accepted: {cmd}"
            );
        }
    }

    #[test]
    fn a_mismatched_dollar_zero_is_refused() {
        let err = translate(&argv(&[
            "/bin/sh",
            "-c",
            "git-upload-pack '/srv/repo'",
            "something-else",
        ]))
        .unwrap_err();
        assert!(err.contains("argv[0]"), "unexpected: {err}");
    }

    #[test]
    fn an_unterminated_or_unquoted_path_is_refused() {
        for cmd in [
            "git-upload-pack '/srv/repo",
            "git-upload-pack /srv/repo'",
            "git-upload-pack ''",
            "git-upload-pack '",
        ] {
            assert!(
                translate(&argv(&["/bin/sh", "-c", cmd])).is_err(),
                "accepted: {cmd}"
            );
        }
    }

    #[test]
    fn shell_dispatch_never_claims_a_git_config_flag() {
        // `git -c key=value` has the same second argument as a shell `-c`.
        assert!(!is_shell_argv(&argv(&[
            "git",
            "-c",
            "user.name=x",
            "commit"
        ])));
        assert!(!is_shell_argv(&argv(&["/usr/lib/git-core/git", "-c", "x"])));
        assert!(is_shell_argv(&argv(&[
            "/bin/sh",
            "-c",
            "git-upload-pack '/s'"
        ])));
        assert!(is_shell_argv(&argv(&["/usr/bin/dash", "-c", "x"])));
        assert!(!is_shell_argv(&argv(&["/bin/sh", "script.sh"])));
        assert!(!is_shell_argv(&argv(&[])));
    }
}
