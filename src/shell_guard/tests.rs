use super::*;
use std::os::unix::fs::PermissionsExt;

#[test]
fn excerpt_marks_matching_line_with_context() {
    let body = b"line one\npkill x\nline three\n";
    let start = 9;
    let out = report::excerpt(body, start, start + 7, true);
    assert!(out.contains(">     2 | pkill x"), "got: {}", out);
    assert!(out.contains("    1 | line one"), "got: {}", out);
    assert!(out.contains("    3 | line three"), "got: {}", out);
}

#[test]
fn labelled_hints_become_separate_report_lines() {
    assert_eq!(
        report::guidance("why. Instead: do x. Operator: sudo y"),
        "  -> Reason: why.\n  -> Instead: do x.\n  -> Operator only: sudo y"
    );
    assert_eq!(report::guidance("plain"), "  -> Hint: plain");
    for (id, _, hint, scope, _) in shell_config::SHELL_PATTERNS {
        let ok = *scope == "file" || report::guidance(hint).contains("\n  -> Instead: ");
        assert!(ok, "rule {id} has no Instead label: {hint}");
    }
}

#[test]
fn script_source_reports_give_a_cause_and_next_step() {
    for (text, id) in [
        (report::fd_block_report("/f", "T"), "fd-script-source"),
        (report::unreadable_report("/f", "T"), "script-unreadable"),
    ] {
        for part in [id, "-> Reason: ", "-> Instead: ", "-> Origin: "] {
            assert!(text.contains(part), "missing {part:?} in: {text}");
        }
    }
}

#[test]
fn fd_path_classification() {
    assert!(fd::is_fd_path("/proc/self/fd/3"));
    assert!(fd::is_fd_path("/dev/fd/63"));
    assert!(fd::is_fd_path("/dev/stdin"));
    assert!(!fd::is_fd_path("/tmp/script.sh"));
    assert!(!fd::is_fd_path("relative.sh"));
}

#[test]
fn staged_memfd_roundtrip_verifies_seals_and_rewinds() {
    let path = fd::memfd_exec_path(b"echo hello\n");
    let body = fd::read_staged_fd(&path).expect("staged memfd must verify");
    assert_eq!(body, b"echo hello\n");
}

#[test]
fn read_staged_fd_rejects_regular_paths_and_pipes() {
    assert!(fd::read_staged_fd("/tmp").is_none());
    assert!(fd::read_staged_fd("/proc/self/fd/0").is_none());
}

fn rules() -> Vec<Rule> {
    compile_rules()
}

#[test]
fn all_patterns_compile() {
    assert_eq!(rules().len(), shell_config::SHELL_PATTERNS.len());
}

#[derive(serde::Deserialize)]
struct MatrixCase {
    id: String,
    input: String,
    expect: String,
    rule: Option<String>,
    #[serde(default = "default_matrix_ctx")]
    ctx: String,
}

fn default_matrix_ctx() -> String {
    "command".to_string()
}

#[derive(serde::Deserialize)]
struct Matrix {
    cases: Vec<MatrixCase>,
}

#[test]
fn policy_matrix_agrees() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let text = fs::read_to_string(format!(
        "{}/config/shell_guard_policy_matrix.yaml",
        manifest
    ))
    .expect("matrix yaml readable");
    let matrix: Matrix = noyalib::compat::serde_yaml::from_str(&text).expect("matrix yaml parses");
    assert!(!matrix.cases.is_empty());
    let rules = rules();
    for case in &matrix.cases {
        assert!(
            case.ctx == "command" || case.ctx == "script" || case.ctx == "untrusted-script",
            "case {}: bad ctx {:?}",
            case.id,
            case.ctx
        );
        let hit = report::find_hit(case.input.as_bytes(), &rules, &case.ctx);
        match case.expect.as_str() {
            "blocked" => {
                let found =
                    hit.unwrap_or_else(|| panic!("case {}: expected a hit, got allow", case.id));
                assert_eq!(
                    found.rule.mode, "block",
                    "case {}: expected a block rule, matched report rule {}",
                    case.id, found.rule.id
                );
                if let Some(want) = &case.rule {
                    assert_eq!(&found.rule.id, want, "case {}: wrong rule matched", case.id);
                }
            }
            "reported" => {
                let found =
                    hit.unwrap_or_else(|| panic!("case {}: expected a hit, got allow", case.id));
                assert_eq!(
                    found.rule.mode, "report",
                    "case {}: expected a report rule, matched block rule {}",
                    case.id, found.rule.id
                );
                if let Some(want) = &case.rule {
                    assert_eq!(&found.rule.id, want, "case {}: wrong rule matched", case.id);
                }
            }
            "allowed" => {
                assert!(
                    hit.as_ref().is_none_or(|h| h.rule.mode == "report"),
                    "case {}: expected allow, got block by {}",
                    case.id,
                    hit.unwrap().rule.id
                );
            }
            other => panic!("case {}: bad expect {:?}", case.id, other),
        }
    }
}

#[test]
fn every_pattern_has_a_blocked_case() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let text = fs::read_to_string(format!(
        "{}/config/shell_guard_policy_matrix.yaml",
        manifest
    ))
    .expect("matrix yaml readable");
    let matrix: Matrix = noyalib::compat::serde_yaml::from_str(&text).expect("matrix yaml parses");
    for (id, _, _, scope, mode) in shell_config::SHELL_PATTERNS {
        if *scope == "file" {
            continue;
        }
        let want = if *mode == "report" {
            "reported"
        } else {
            "blocked"
        };
        assert!(
            matrix.cases.iter().any(|c| {
                c.expect == want
                    && c.rule.as_deref() == Some(*id)
                    && (*scope == "both" || *scope == c.ctx)
            }),
            "pattern {} (mode {:?}) has no {:?} matrix case in a context its scope {:?} applies to",
            id,
            mode,
            want,
            scope
        );
    }
}

#[test]
fn ids_are_unique() {
    let mut seen = std::collections::HashSet::new();
    for (id, _, _, _, _) in shell_config::SHELL_PATTERNS {
        assert!(seen.insert(id), "duplicate pattern id {}", id);
    }
}

#[test]
fn scopes_are_valid() {
    for (id, _, _, scope, mode) in shell_config::SHELL_PATTERNS {
        assert!(
            *scope == "command"
                || *scope == "script"
                || *scope == "untrusted-script"
                || *scope == "both"
                || *scope == "file",
            "pattern {} has invalid scope {:?}",
            id,
            scope
        );
        assert!(
            *mode == "block" || *mode == "report",
            "pattern {} has invalid mode {:?}",
            id,
            mode
        );
    }
}

#[test]
fn should_block_only_for_block_mode() {
    let make = |mode: &'static str| Rule {
        id: "t-mode",
        re: Regex::new(r"\bzz-probe\b").unwrap(),
        hint: "h",
        scope: "both",
        mode,
    };
    assert!(report::should_block(&make("block")));
    assert!(!report::should_block(&make("report")));
}

#[test]
fn command_scoped_rule_is_invisible_in_script_context() {
    let rule = Rule {
        id: "t-cmd-only",
        re: Regex::new(r"\bzz-probe\b").unwrap(),
        hint: "h",
        scope: "command",
        mode: "block",
    };
    let rules = vec![rule];
    assert!(report::find_hit(b"zz-probe x", &rules, "command").is_some());
    assert!(report::find_hit(b"zz-probe x", &rules, "script").is_none());
}

#[test]
fn script_scoped_rule_is_invisible_in_command_context() {
    let rule = Rule {
        id: "t-script-only",
        re: Regex::new(r"\bzz-probe\b").unwrap(),
        hint: "h",
        scope: "script",
        mode: "block",
    };
    let rules = vec![rule];
    assert!(report::find_hit(b"zz-probe x", &rules, "script").is_some());
    assert!(report::find_hit(b"zz-probe x", &rules, "command").is_none());
}

#[test]
fn both_scoped_rule_matches_everywhere() {
    let rule = Rule {
        id: "t-both",
        re: Regex::new(r"\bzz-probe\b").unwrap(),
        hint: "h",
        scope: "both",
        mode: "block",
    };
    let rules = vec![rule];
    assert!(report::find_hit(b"zz-probe x", &rules, "command").is_some());
    assert!(report::find_hit(b"zz-probe x", &rules, "script").is_some());
}

static ENVP_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn envp_preserves_caller_environment_and_path() {
    let _g = ENVP_LOCK.lock().unwrap();
    std::env::set_var("AMI_QUIET_MODE", "1");
    std::env::set_var("_CI_CAPS_SCRUBBED", "1");
    std::env::set_var("SHG_TEST_STRIP_ME", "x");
    std::env::set_var("SHG_SCRIPT_PATH", "/tmp/spoofed");
    let envp = build_envp(None);
    std::env::remove_var("AMI_QUIET_MODE");
    std::env::remove_var("_CI_CAPS_SCRUBBED");
    std::env::remove_var("SHG_TEST_STRIP_ME");
    std::env::remove_var("SHG_SCRIPT_PATH");
    let flat: Vec<String> = envp
        .iter()
        .map(|c| c.to_string_lossy().to_string())
        .collect();
    assert!(
        flat.iter().any(|e| e == "AMI_QUIET_MODE=1"),
        "AMI_* must survive the guard env allow-list (banner quiet mode): {:?}",
        flat
    );
    assert!(
        flat.iter().any(|e| e == "_CI_CAPS_SCRUBBED=1"),
        "_CI_* must survive the guard env allow-list (hook cap-scrub sentinel, \
         else the pre-commit re-exec loops): {:?}",
        flat
    );
    assert!(flat.iter().any(|e| e == "SHG_TEST_STRIP_ME=x"));
    let caller_path = std::env::var("PATH").unwrap();
    assert!(flat.iter().any(|e| e == &format!("PATH={caller_path}")));
    assert!(
        !flat.iter().any(|e| e.starts_with("SHG_SCRIPT_PATH=")),
        "caller-supplied SHG_SCRIPT_PATH must be dropped (only the guard sets it)"
    );
}

#[test]
fn envp_removes_shell_injection_and_loader_variables() {
    let _g = ENVP_LOCK.lock().unwrap();
    std::env::set_var("BASH_ENV", "/tmp/evil");
    std::env::set_var("LD_PRELOAD", "/tmp/evil.so");
    std::env::set_var("SHG_TEST_KEEP", "yes");
    let envp = build_envp(None);
    std::env::remove_var("BASH_ENV");
    std::env::remove_var("LD_PRELOAD");
    std::env::remove_var("SHG_TEST_KEEP");
    let flat: Vec<String> = envp
        .iter()
        .map(|c| c.to_string_lossy().to_string())
        .collect();
    assert!(!flat.iter().any(|e| e.starts_with("BASH_ENV=")));
    assert!(!flat.iter().any(|e| e.starts_with("LD_PRELOAD=")));
    assert!(flat.iter().any(|e| e == "SHG_TEST_KEEP=yes"));
}

#[test]
fn envp_injects_staged_script_path() {
    let envp = build_envp(Some(Path::new("/repo/scripts/tool.sh")));
    let flat: Vec<String> = envp
        .iter()
        .map(|c| c.to_string_lossy().to_string())
        .collect();
    assert!(
        flat.iter()
            .any(|e| e == "SHG_SCRIPT_PATH=/repo/scripts/tool.sh"),
        "staged scripts must learn their original path: {:?}",
        flat
    );
}

#[test]
fn sanitize_redacts_assignments() {
    assert_eq!(
        report::sanitize_cmd(b"FOO=secret make test"),
        "FOO=... make test"
    );
    assert_eq!(report::sanitize_cmd(b"echo A=1"), "echo A=...");
}

#[test]
fn sanitize_truncates_and_replaces_quotes() {
    let long = vec![b'x'; 500];
    assert_eq!(report::sanitize_cmd(&long).chars().count(), 200);
    assert_eq!(report::sanitize_cmd(b"it's"), "it\u{2019}s");
}

#[test]
fn parents_of_tmp_are_not_root_locked() {
    let dir = std::env::temp_dir().join(format!("shg-parents-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let f = dir.join("x.sh");
    fs::write(&f, b"echo hi\n").unwrap();
    assert!(!parents_root_locked_or_anchored(&f));
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn tmpdir_is_not_immutable() {
    let dir = std::env::temp_dir().join(format!("shg-immutable-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    assert!(!super::fsflags::dir_is_immutable(&dir));
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn system_paths_pass_anchored_check() {
    if Path::new("/etc/hostname").exists() {
        assert!(parents_root_locked_or_anchored(Path::new("/etc/hostname")));
    }
}

#[test]
fn trusted_regular_script_with_alternate_shell_text_is_classified_trusted() {
    if getuid().as_raw() != 0 {
        return;
    }
    let dir = PathBuf::from(format!("/root/shg-trusted-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.join("package-script.sh");
    fs::write(&path, b"#!/bin/sh\nprintf '%s\\n' dash\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    let class = classify_script(&path.into_os_string());
    assert!(matches!(class, ScriptClass::Trusted));
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn trusted_regular_script_over_text_limit_is_classified_trusted() {
    if getuid().as_raw() != 0 {
        return;
    }
    let dir = PathBuf::from(format!("/root/shg-trusted-large-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.join("package-script.sh");
    fs::write(&path, vec![b'x'; MAX_TEXT + 1]).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    let class = classify_script(&path.into_os_string());
    assert!(matches!(class, ScriptClass::Trusted));
    fs::remove_dir_all(&dir).ok();
}

fn argv(parts: &[&str]) -> Vec<OsString> {
    parts.iter().map(OsString::from).collect()
}

fn command_text(parts: &[&str]) -> Option<Vec<u8>> {
    match classify(&argv(parts)) {
        Invocation::Command(text) => Some(text),
        _ => None,
    }
}

#[test]
fn any_short_bundle_containing_c_is_a_command() {
    // HG-06: -cx and friends must be scanned exactly like -c.
    for flag in ["-c", "-cx", "-xc", "-ec", "-ce", "-exc"] {
        assert_eq!(
            command_text(&["bash", flag, "payload"]),
            Some(b"payload".to_vec()),
            "{flag} must classify as a command"
        );
    }
}

#[test]
fn c_after_other_options_is_a_command() {
    assert_eq!(
        command_text(&["bash", "-o", "errexit", "-c", "payload"]),
        Some(b"payload".to_vec())
    );
    assert_eq!(
        command_text(&["bash", "-eo", "pipefail", "-c", "payload"]),
        Some(b"payload".to_vec())
    );
    assert_eq!(
        command_text(&["bash", "-O", "extglob", "-c", "payload"]),
        Some(b"payload".to_vec())
    );
    assert_eq!(
        command_text(&["bash", "--norc", "-c", "payload"]),
        Some(b"payload".to_vec())
    );
    assert_eq!(
        command_text(&["bash", "-x", "-c", "payload"]),
        Some(b"payload".to_vec())
    );
}

#[test]
fn bundle_with_c_and_no_text_passes_through() {
    assert!(matches!(
        classify(&argv(&["bash", "-xc"])),
        Invocation::PassThrough
    ));
}

#[test]
fn option_argument_is_not_taken_as_the_script() {
    match classify(&argv(&["bash", "-o", "errexit", "script.sh"])) {
        Invocation::Script(path, idx) => {
            assert_eq!(path, OsString::from("script.sh"));
            assert_eq!(idx, 3);
        }
        _ => panic!("expected the script after -o errexit"),
    }
}

/// Ansible's local-connection temp-dir bootstrap runs through the system
/// shell. With dash guarded, this exact text must pass (deploy-ci regression).
const ANSIBLE_TMP_BOOTSTRAP: &str = "( umask 77 && mkdir -p \"` echo ~/.ansible/tmp `\"&& mkdir \"` echo ~/.ansible/tmp/ansible-tmp-1795806176.2671945-1819052-1 `\" && echo ansible-tmp-1795806176.2671945-1819052-1=\"` echo ~/.ansible/tmp/ansible-tmp-1795806176.2671945-1819052-1 `\" ) && sleep 0";

#[test]
fn ansible_tmp_bootstrap_is_not_blocked() {
    let rules = rules();
    if let Some(hit) = report::find_hit(ANSIBLE_TMP_BOOTSTRAP.as_bytes(), &rules, "command") {
        assert_ne!(hit.rule.mode, "block", "blocked by rule {}", hit.rule.id);
    }
}

fn blocking_rule(text: &str) -> Option<&'static str> {
    let rules = rules();
    report::find_hit(text.as_bytes(), &rules, "command")
        .filter(|hit| hit.rule.mode == "block")
        .map(|hit| hit.rule.id)
}

/// Ansible's default local execution wraps the bootstrap in a second
/// `/bin/sh` invocation. The guard must keep blocking that nested shape;
/// WORKSPACE-CI plays drop the wrap (`ansible_shell_executable: ''`).
#[test]
fn ansible_nested_sh_wrap_is_blocked() {
    let outer = format!("/bin/sh -c '{}'", ANSIBLE_TMP_BOOTSTRAP);
    assert_eq!(blocking_rule(&outer), Some("inline-shell"));
}

/// Builtin `sh` temp cleanup discards its output and stays blocked; the
/// WORKSPACE-CI `guarded_sh` plugin's cleanup keeps output and passes.
#[test]
fn ansible_tmp_cleanup_needs_kept_output() {
    let path = "/home/agent/.ansible/tmp/ansible-tmp-1795806176.2671945-1819052-1/";
    let discarded = format!("rm -f -r {path} > /dev/null 2>&1");
    assert_eq!(blocking_rule(&discarded), Some("suppress-null"));
    assert_eq!(blocking_rule(&format!("rm -f -r {path} ")), None);
}
