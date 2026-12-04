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
    let target = target_positional(argv_os, state)?;
    Some(anchor(target, std::env::current_dir().ok()?))
}

/// The raw target operand of an `init` or `clone`, possibly relative. Shared so
/// the scope decision and the git-dir resolution parse argv identically.
#[cfg(feature = "capability-mode")]
fn target_positional(argv_os: &[OsString], state: Option<&ArgState>) -> Option<PathBuf> {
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
    match sub {
        "init" => positionals.first().cloned(),
        "clone" => positionals.get(1).cloned().or_else(|| {
            positionals.first().and_then(|repo| {
                let name = repo.file_name()?.to_str()?;
                Some(PathBuf::from(name.strip_suffix(".git").unwrap_or(name)))
            })
        }),
        _ => None,
    }
}

#[cfg(feature = "capability-mode")]
fn anchor(target: PathBuf, base: PathBuf) -> PathBuf {
    if target.is_absolute() {
        target
    } else {
        base.join(target)
    }
}

/// The directory Git will be in when it creates the repo: the cwd relocated by
/// every leading `-C`. Git applies those before the subcommand, so a bare
/// `git -C /srv/x init` creates /srv/x/.git, not a repo under the caller's cwd.
#[cfg(feature = "capability-mode")]
fn base_dir(state: Option<&ArgState>) -> Option<PathBuf> {
    let mut base = std::env::current_dir().ok()?;
    let loc = crate::args::repo_location_args(state?);
    let mut i = 0;
    while i < loc.len() {
        if loc[i].as_encoded_bytes() == b"-C" {
            if let Some(p) = loc.get(i + 1) {
                base = anchor(PathBuf::from(p), base);
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    Some(base)
}

/// The git dir an `init` or `clone` will create, or None for any other verb.
///
/// The startup `rev-parse --absolute-git-dir` answers for the **enclosing** repo,
/// because the target does not exist yet. Using that value misdirects every
/// brokered subcommand: `index-pack` writes the fetched objects into the
/// enclosing repo, the new repo's own object store stays empty, and `clone`
/// fails with `trying to write ref ... with nonexistent object`. It also leaves
/// the new repo without the ownership split, because the post-exec relock aims
/// at the enclosing git dir instead.
///
/// The value stays guard-owned: it is derived from the same argv the scope
/// decision already validates, never from the client's forwarded environment.
#[cfg(feature = "capability-mode")]
pub(crate) fn init_clone_git_dir(
    argv_os: &[OsString],
    state: Option<&ArgState>,
) -> Option<PathBuf> {
    let sub = state?.subcommand.as_deref()?;
    if sub != "init" && sub != "clone" {
        return None;
    }
    // A bare `git init` creates the repo in the directory Git will be in, which
    // a leading -C relocates.
    let base = base_dir(state)?;
    let target = match target_positional(argv_os, state) {
        Some(t) => anchor(t, base.clone()),
        None => base.clone(),
    };

    let mut separate: Option<PathBuf> = None;
    let mut bare = false;
    let mut after_sub = false;
    let mut take_next = false;
    for arg in argv_os.iter().skip(1) {
        let bytes = arg.as_encoded_bytes();
        if !after_sub {
            if bytes == sub.as_bytes() {
                after_sub = true;
            }
            continue;
        }
        if take_next {
            separate = Some(PathBuf::from(arg));
            take_next = false;
            continue;
        }
        if let Some(v) = arg.to_string_lossy().strip_prefix("--separate-git-dir=") {
            separate = Some(PathBuf::from(v));
        } else if bytes == b"--separate-git-dir" {
            take_next = true;
        } else if bytes == b"--bare" {
            bare = true;
        }
    }

    let dir = match separate {
        Some(p) => p,
        None if bare => target.clone(),
        None => target.join(".git"),
    };
    Some(anchor(dir, base))
}

#[cfg(all(test, feature = "capability-mode"))]
mod tests {
    use super::{init_clone_git_dir, init_clone_target};
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;

    fn argv(words: &[&str]) -> Vec<OsString> {
        let mut v = vec![OsString::from("git")];
        v.extend(words.iter().map(OsString::from));
        v
    }

    fn state(words: &[&str]) -> crate::args::ArgState {
        let a = argv(words);
        let bytes: Vec<&[u8]> = a.iter().map(|x| x.as_bytes()).collect();
        crate::args::parse_args(&bytes).expect("parse")
    }

    fn cwd() -> PathBuf {
        std::env::current_dir().expect("cwd")
    }

    #[test]
    fn clone_target_dir_becomes_its_own_git_dir() {
        // The regression: the startup rev-parse answered for the enclosing
        // repo, so index-pack wrote the fetched objects there and clone died
        // with "nonexistent object".
        let a = argv(&["clone", "git@host:org/repo.git", "/srv/repo"]);
        let s = state(&["clone", "git@host:org/repo.git", "/srv/repo"]);
        assert_eq!(
            init_clone_git_dir(&a, Some(&s)),
            Some(PathBuf::from("/srv/repo/.git"))
        );
    }

    #[test]
    fn clone_without_a_target_derives_the_name_from_the_url() {
        let a = argv(&["clone", "git@host:org/repo.git"]);
        let s = state(&["clone", "git@host:org/repo.git"]);
        assert_eq!(
            init_clone_git_dir(&a, Some(&s)),
            Some(cwd().join("repo/.git"))
        );
        assert_eq!(init_clone_target(&a, Some(&s)), Some(cwd().join("repo")));
    }

    #[test]
    fn a_relative_clone_target_is_anchored_at_the_cwd() {
        let a = argv(&["clone", "git@host:org/repo.git", "sub/repo"]);
        let s = state(&["clone", "git@host:org/repo.git", "sub/repo"]);
        assert_eq!(
            init_clone_git_dir(&a, Some(&s)),
            Some(cwd().join("sub/repo/.git"))
        );
    }

    #[test]
    fn bare_clone_makes_the_target_itself_the_git_dir() {
        let a = argv(&["clone", "--bare", "git@host:org/repo.git", "/srv/repo"]);
        let s = state(&["clone", "--bare", "git@host:org/repo.git", "/srv/repo"]);
        assert_eq!(
            init_clone_git_dir(&a, Some(&s)),
            Some(PathBuf::from("/srv/repo"))
        );
    }

    #[test]
    fn separate_git_dir_wins_over_the_target() {
        for words in [
            vec!["clone", "--separate-git-dir=/srv/gd", "u", "/srv/repo"],
            vec!["clone", "--separate-git-dir", "/srv/gd", "u", "/srv/repo"],
        ] {
            let a = argv(&words);
            let s = state(&words);
            assert_eq!(
                init_clone_git_dir(&a, Some(&s)),
                Some(PathBuf::from("/srv/gd")),
                "words: {words:?}"
            );
        }
    }

    #[test]
    fn init_uses_its_positional_or_the_cwd() {
        let a = argv(&["init", "/srv/new"]);
        let s = state(&["init", "/srv/new"]);
        assert_eq!(
            init_clone_git_dir(&a, Some(&s)),
            Some(PathBuf::from("/srv/new/.git"))
        );
        let a = argv(&["init"]);
        let s = state(&["init"]);
        assert_eq!(init_clone_git_dir(&a, Some(&s)), Some(cwd().join(".git")));
    }

    #[test]
    fn a_leading_dash_c_relocates_the_created_repo() {
        // Git applies -C before the subcommand, so `git -C /srv/x init` creates
        // /srv/x/.git. Anchoring at the caller's cwd aimed the ownership split
        // and every brokered subcommand at the wrong repository.
        let a = argv(&["-C", "/srv/x", "init", "-q"]);
        let s = state(&["-C", "/srv/x", "init", "-q"]);
        assert_eq!(
            init_clone_git_dir(&a, Some(&s)),
            Some(PathBuf::from("/srv/x/.git"))
        );
        let a = argv(&["-C", "/srv", "clone", "u", "repo"]);
        let s = state(&["-C", "/srv", "clone", "u", "repo"]);
        assert_eq!(
            init_clone_git_dir(&a, Some(&s)),
            Some(PathBuf::from("/srv/repo/.git"))
        );
    }

    #[test]
    fn stacked_dash_c_pairs_accumulate() {
        let a = argv(&["-C", "/srv", "-C", "x", "init"]);
        let s = state(&["-C", "/srv", "-C", "x", "init"]);
        assert_eq!(
            init_clone_git_dir(&a, Some(&s)),
            Some(PathBuf::from("/srv/x/.git"))
        );
    }

    #[test]
    fn other_verbs_keep_the_startup_resolution() {
        for words in [vec!["status"], vec!["commit", "-m", "x"], vec!["fetch"]] {
            let a = argv(&words);
            let s = state(&words);
            assert_eq!(init_clone_git_dir(&a, Some(&s)), None, "words: {words:?}");
        }
    }

    #[test]
    fn flags_with_operands_are_not_mistaken_for_the_target() {
        let a = argv(&["clone", "-b", "main", "--depth", "1", "u", "/srv/repo"]);
        let s = state(&["clone", "-b", "main", "--depth", "1", "u", "/srv/repo"]);
        assert_eq!(
            init_clone_git_dir(&a, Some(&s)),
            Some(PathBuf::from("/srv/repo/.git"))
        );
    }
}
