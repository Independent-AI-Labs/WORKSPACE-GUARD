use super::*;

#[test]
fn encode_decode_roundtrip() {
    let entries = git_dir_entries(Uid::from_raw(4242));
    let bytes = encode(&entries);
    assert_eq!(bytes.len(), 4 + entries.len() * ENTRY_LEN);
    assert_eq!(decode(&bytes), Some(entries));
}

#[test]
fn decode_rejects_bad_version_and_truncation() {
    let entries = git_dir_entries(Uid::from_raw(4242));
    let mut bytes = encode(&entries);
    bytes[0] = 3;
    assert_eq!(decode(&bytes), None);
    let bytes = encode(&entries);
    assert_eq!(decode(&bytes[..bytes.len() - 1]), None);
    assert_eq!(decode(&[]), None);
}

#[test]
fn decode_rejects_a_duplicate_named_entry() {
    let mut entries = git_dir_entries(Uid::from_raw(4242));
    entries.push(AclEntry::new(TAG_USER, PERM_RWX, 4242));
    assert_eq!(decode(&encode(&entries)), None);
}

#[test]
fn decode_rejects_a_duplicate_base_entry() {
    let mut entries = git_dir_entries(Uid::from_raw(4242));
    entries.push(AclEntry::new(TAG_OTHER, PERM_RX, NO_ID));
    assert_eq!(decode(&encode(&entries)), None);
}

#[test]
fn decode_rejects_an_unknown_tag_and_an_out_of_range_permission() {
    let mut entries = git_dir_entries(Uid::from_raw(4242));
    entries.push(AclEntry::new(0x40, PERM_RWX, 7));
    assert_eq!(decode(&encode(&entries)), None);
    let mut entries = git_dir_entries(Uid::from_raw(4242));
    entries[1].perm = 0o10;
    assert_eq!(decode(&encode(&entries)), None);
}

#[test]
fn decode_rejects_a_named_entry_without_a_mask() {
    let entries = vec![
        AclEntry::new(TAG_USER_OBJ, PERM_RWX, NO_ID),
        AclEntry::new(TAG_USER, PERM_RWX, 4242),
        AclEntry::new(TAG_GROUP_OBJ, PERM_RX, NO_ID),
        AclEntry::new(TAG_OTHER, PERM_RX, NO_ID),
    ];
    assert_eq!(decode(&encode(&entries)), None);
}

#[test]
fn decode_rejects_a_missing_base_entry() {
    let entries = vec![
        AclEntry::new(TAG_USER_OBJ, PERM_RWX, NO_ID),
        AclEntry::new(TAG_GROUP_OBJ, PERM_RX, NO_ID),
        AclEntry::new(TAG_MASK, PERM_RWX, NO_ID),
    ];
    assert_eq!(decode(&encode(&entries)), None);
}

#[test]
fn grants_named_user_matches_only_the_named_uid() {
    let bytes = encode(&git_dir_entries(Uid::from_raw(4242)));
    assert!(grants_named_user(&bytes, Uid::from_raw(4242), PERM_RWX));
    assert!(!grants_named_user(&bytes, Uid::from_raw(4243), PERM_RWX));
    assert!(!grants_named_user(&[], Uid::from_raw(4242), PERM_RWX));
}

#[test]
fn git_dir_acl_keeps_group_and_other_read_only() {
    let entries = git_dir_entries(Uid::from_raw(4242));
    let group = entries.iter().find(|e| e.tag == TAG_GROUP_OBJ).unwrap();
    let other = entries.iter().find(|e| e.tag == TAG_OTHER).unwrap();
    let mask = entries.iter().find(|e| e.tag == TAG_MASK).unwrap();
    assert_eq!(group.perm, PERM_RX);
    assert_eq!(other.perm, PERM_RX);
    assert_eq!(mask.perm, PERM_RWX);
}

#[test]
fn worktree_default_acl_names_both_principals_and_an_explicit_mask() {
    let entries = default_entries_preserving(0o755, Uid::from_raw(4242), Uid::from_raw(1000));
    let named: Vec<u32> = entries
        .iter()
        .filter(|e| e.tag == TAG_USER)
        .map(|e| e.id)
        .collect();
    assert_eq!(named, vec![4242, 1000]);
    let mask = entries.iter().find(|e| e.tag == TAG_MASK).unwrap();
    assert_eq!(mask.perm, PERM_RWX);
}

#[test]
fn preserving_acl_names_both_principals_and_keeps_the_mode_bits() {
    let entries = access_entries_preserving(0o640, Uid::from_raw(4242), Uid::from_raw(1000));
    let owner = entries.iter().find(|e| e.tag == TAG_USER_OBJ).unwrap();
    let group = entries.iter().find(|e| e.tag == TAG_GROUP_OBJ).unwrap();
    let other = entries.iter().find(|e| e.tag == TAG_OTHER).unwrap();
    assert_eq!((owner.perm, group.perm, other.perm), (6, 4, 0));
    let raw = encode(&entries);
    assert!(grants_named_user(&raw, Uid::from_raw(4242), PERM_RWX));
    assert!(grants_named_user(&raw, Uid::from_raw(1000), PERM_RWX));
}

#[test]
fn policy_acl_names_nobody_and_does_not_widen_the_mask() {
    let entries = policy_entries_preserving(0o644);
    assert!(!entries.iter().any(|e| e.tag == TAG_USER));
    let mask = entries.iter().find(|e| e.tag == TAG_MASK).unwrap();
    let group = entries.iter().find(|e| e.tag == TAG_GROUP_OBJ).unwrap();
    assert_eq!(mask.perm, 4);
    assert_eq!(group.perm, 4);
    let raw = encode(&entries);
    assert!(!grants_named_user(&raw, Uid::from_raw(4242), PERM_WRITE));
    assert!(!grants_named_user(&raw, Uid::from_raw(1000), PERM_WRITE));
}

#[test]
fn ensure_acl_writes_then_is_idempotent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wsgit = Uid::from_raw(4242);
    let attr = access_attr();
    let entries = access_entries_preserving(0o755, wsgit, Uid::from_raw(1000));
    assert_eq!(read_acl(dir.path(), &attr).unwrap(), None);
    ensure_acl(dir.path(), &attr, &entries).expect("first write");
    let first = read_acl(dir.path(), &attr).unwrap().expect("acl present");
    assert!(grants_named_user(&first, wsgit, PERM_RWX));
    ensure_acl(dir.path(), &attr, &entries).expect("second write");
    let second = read_acl(dir.path(), &attr).unwrap().expect("acl present");
    assert_eq!(first, second);
}

#[test]
fn preserving_default_acl_grants_both_identities() {
    let dir = tempfile::tempdir().expect("tempdir");
    let entries = default_entries_preserving(0o700, Uid::from_raw(4242), Uid::from_raw(1000));
    ensure_acl(dir.path(), &default_attr(), &entries).expect("default acl");
    let default = read_acl(dir.path(), &default_attr())
        .unwrap()
        .expect("default");
    assert!(grants_named_user(&default, Uid::from_raw(4242), PERM_RWX));
    assert!(grants_named_user(&default, Uid::from_raw(1000), PERM_RWX));
    let other = decode(&default)
        .unwrap()
        .into_iter()
        .find(|e| e.tag == TAG_OTHER)
        .unwrap();
    assert_eq!(other.perm, 0);
}

fn walk(dir: &Path) -> Vec<String> {
    let mut drift = Vec::new();
    own_worktree_acls(dir, Uid::from_raw(4242), Uid::from_raw(1000), &mut drift);
    drift
}

fn acl_of(path: &Path) -> Option<Vec<u8>> {
    read_acl(path, &access_attr()).expect("acl read")
}

const PRUNED: [&str; 6] = [
    ".git",
    ".venv",
    "node_modules",
    "target",
    ".boot-linux",
    ".boot-macos",
];

#[test]
fn worktree_walk_prunes_build_trees_and_boot_overlays() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    for pruned in PRUNED {
        let sub = root.join(pruned);
        fs::create_dir_all(&sub).expect("pruned dir");
        fs::write(sub.join("inner"), b"x").expect("inner");
    }
    let src = root.join("src");
    fs::create_dir_all(&src).expect("src");
    let kept = src.join("keep.rs");
    fs::write(&kept, b"x").expect("kept");

    assert!(walk(root).is_empty(), "walk must not report drift");
    let raw = acl_of(&kept).expect("tracked entry must be granted");
    assert!(grants_named_user(&raw, Uid::from_raw(4242), PERM_RWX));
    assert!(grants_named_user(&raw, Uid::from_raw(1000), PERM_RWX));
    for pruned in PRUNED {
        let sub = root.join(pruned);
        assert_eq!(acl_of(&sub), None, "{pruned} must not be granted");
        assert_eq!(acl_of(&sub.join("inner")), None, "{pruned}/inner");
    }
}

#[test]
fn worktree_walk_never_grants_a_symlink_or_its_target() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).expect("repo");
    let outside = dir.path().join("outside");
    fs::write(&outside, b"x").expect("outside");
    let link = root.join("link");
    std::os::unix::fs::symlink(&outside, &link).expect("symlink");

    assert!(walk(&root).is_empty());
    let link_acl = read_acl(&link, &access_attr());
    assert!(
        !matches!(link_acl, Ok(Some(_))),
        "the link itself must stay ungranted: {link_acl:?}"
    );
    assert_eq!(
        acl_of(&outside),
        None,
        "the link target must stay ungranted"
    );
}

#[test]
fn worktree_walk_preserves_entry_permission_bits() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let f = root.join("ordinary.txt");
    fs::write(&f, b"x").expect("file");
    fs::set_permissions(&f, fs::Permissions::from_mode(0o640)).expect("mode");

    assert!(walk(root).is_empty());
    let entries = decode(&acl_of(&f).expect("acl")).expect("decode");
    let owner = entries.iter().find(|e| e.tag == TAG_USER_OBJ).unwrap();
    let group = entries.iter().find(|e| e.tag == TAG_GROUP_OBJ).unwrap();
    let other = entries.iter().find(|e| e.tag == TAG_OTHER).unwrap();
    assert_eq!((owner.perm, group.perm, other.perm), (6, 4, 0));
    let default = read_acl(root, &default_attr()).unwrap().expect("default");
    assert!(grants_named_user(&default, Uid::from_raw(1000), PERM_RWX));
}

#[test]
fn worktree_walk_sets_a_default_acl_on_the_root_only() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let sub = root.join("src");
    fs::create_dir_all(sub.join("deep")).expect("deep");
    fs::write(sub.join("deep").join("f.rs"), b"x").expect("f");

    assert!(walk(root).is_empty());
    assert!(
        read_acl(root, &default_attr()).unwrap().is_some(),
        "the worktree root carries a default ACL"
    );
    assert_eq!(
        read_acl(&sub, &default_attr()).unwrap(),
        None,
        "a subdirectory must not carry a permanent inherited grant"
    );
    assert_eq!(
        read_acl(&sub.join("deep"), &default_attr()).unwrap(),
        None,
        "a nested subdirectory must not carry one either"
    );
}

#[test]
fn worktree_walk_strips_named_grants_from_declared_policy() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let policy = root.join("quality_exceptions.yaml");
    fs::write(&policy, b"x").expect("policy");
    let wsgit = Uid::from_raw(4242);
    let agent = Uid::from_raw(1000);
    ensure_acl(
        &policy,
        &access_attr(),
        &access_entries_preserving(0o644, wsgit, agent),
    )
    .expect("seed the pre-fix grant");
    assert!(grants_named_user(
        &acl_of(&policy).expect("seeded"),
        wsgit,
        PERM_RWX
    ));

    assert!(walk(root).is_empty());
    let raw = acl_of(&policy).expect("policy acl");
    assert!(
        !grants_named_user(&raw, wsgit, PERM_WRITE),
        "the Git identity must not be able to rewrite gate policy"
    );
    assert!(!grants_named_user(&raw, agent, PERM_WRITE));
}

#[test]
fn worktree_walk_grants_the_agent_on_an_ordinary_clone_entry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let src = root.join("src");
    fs::create_dir_all(&src).expect("src");
    let f = src.join("lib.rs");
    fs::write(&f, b"x").expect("lib");

    assert!(walk(root).is_empty());
    let raw = acl_of(&f).expect("acl");
    assert!(
        grants_named_user(&raw, Uid::from_raw(1000), PERM_RWX),
        "a cloned worktree entry must stay writable by the agent"
    );
}

#[test]
fn is_locked_policy_follows_the_declared_path_lists() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let mut declared = Vec::new();
    for name in [
        "quality_exceptions.yaml",
        "banned_words_exceptions.yaml",
        "banned_words_exceptions_v5.yaml",
        "sensitive_files_exceptions.yaml",
        "file_classifications.yaml",
        "markdown_docs.yaml",
        "coverage_thresholds.yaml",
        "file_length_limits.yaml",
        "dead_code.yaml",
        "dependency_excludes.yaml",
        ".gitmodules",
        ".git",
    ] {
        let p = root.join(name);
        fs::write(&p, b"x").expect("entry");
        let meta = fs::symlink_metadata(&p).expect("meta");
        assert!(
            is_locked_policy(name, &meta),
            "{name} must be locked policy"
        );
        declared.push(name);
    }
    for name in ["lib.rs", "README.md", "Makefile", "package.json"] {
        let p = root.join(name);
        fs::write(&p, b"x").expect("entry");
        let meta = fs::symlink_metadata(&p).expect("meta");
        assert!(
            !is_locked_policy(name, &meta),
            "{name} is ordinary worktree, not declared policy"
        );
    }
    assert_eq!(declared.len(), 12);
}

#[test]
fn ensure_git_dir_acl_grants_wsgit_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    ensure_git_dir_acl(dir.path(), Uid::from_raw(4242)).expect("git dir acl");
    let raw = read_acl(dir.path(), &access_attr()).unwrap().expect("acl");
    assert!(grants_named_user(&raw, Uid::from_raw(4242), PERM_RWX));
    assert!(!grants_named_user(&raw, Uid::from_raw(1000), PERM_WRITE));
}

#[test]
fn policy_directory_names_nobody_and_keeps_non_policy_children_granted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let config = root.join("config");
    fs::create_dir_all(config.join("himalaya")).expect("config subdir");
    let policy = config.join("shell_guard_policy.yaml");
    fs::write(&policy, b"x").expect("policy");
    let template = config.join("agent-git-identity.example");
    fs::write(&template, b"x").expect("template");
    let account = config.join("account.toml");
    fs::write(&account, b"x").expect("toml");
    let backup = config.join("coverage_thresholds.yaml.bak.1");
    fs::write(&backup, b"x").expect("backup");
    let nested = root.join("src").join("config");
    fs::create_dir_all(&nested).expect("nested");
    let nested_file = nested.join("app.yaml");
    fs::write(&nested_file, b"x").expect("nested file");

    let agent = Uid::from_raw(1000);
    assert!(walk(root).is_empty(), "walk must not report drift");

    let dir_acl = acl_of(&config).expect("the policy directory must carry an ACL");
    assert!(
        !grants_named_user(&dir_acl, agent, PERM_WRITE),
        "the policy directory must not grant the agent write: unlink permission \
         comes from the directory, so a grant here defeats every file-level lock \
         (REQ-GGUARD-238, S21)"
    );
    let policy_acl = acl_of(&policy).expect("policy file ACL");
    assert!(
        !grants_named_user(&policy_acl, agent, PERM_WRITE),
        "a direct .yaml child of a policy directory is policy"
    );

    for kept in [&template, &account, &backup, &nested_file] {
        let raw = acl_of(kept).expect("a non-policy entry must be granted");
        assert!(
            grants_named_user(&raw, agent, PERM_RWX),
            "{} is not policy and must stay agent-editable",
            kept.display()
        );
    }
    let sub = acl_of(&config.join("himalaya")).expect("subdir ACL");
    assert!(
        grants_named_user(&sub, agent, PERM_RWX),
        "a subdirectory of a policy directory is not policy: the rule is non-recursive"
    );
}

#[test]
fn parent_walk_never_descends_into_a_nested_repository() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let nested = root.join("clone");
    let config = nested.join("config");
    fs::create_dir_all(nested.join(".git")).expect("git dir");
    fs::create_dir_all(&config).expect("config");
    let template = config.join("agent-git-identity.example");
    fs::write(&template, b"x").expect("template");
    fs::write(config.join("shell_guard_policy.yaml"), b"x").expect("policy");

    let agent = Uid::from_raw(1000);
    let mut drift = Vec::new();
    if nix::unistd::geteuid().as_raw() == 0 {
        // Reproduce the live defect: the nested config/ is root-owned, so the
        // root-owned-directory rule classified it as policy from the parent and
        // blanket-stripped every child, undoing the nested repo's own grants.
        nix::unistd::chown(
            &config,
            Some(Uid::from_raw(0)),
            Some(nix::unistd::Gid::from_raw(0)),
        )
        .expect("chown");
        own_worktree_acls(root, Uid::from_raw(4242), agent, &mut drift);
        let raw = acl_of(&template).expect("the nested repo keeps its own ACL");
        assert!(
            grants_named_user(&raw, agent, PERM_RWX),
            "a parent walk must not strip a nested repository's non-policy grants"
        );
    } else {
        own_worktree_acls(root, Uid::from_raw(4242), agent, &mut drift);
        assert!(
            acl_of(&template).is_none(),
            "a parent walk must not write ACLs inside a nested repository"
        );
    }
    assert!(drift.is_empty(), "unexpected drift: {drift:?}");
}

#[test]
fn root_owned_ordinary_dir_is_not_locked_policy() {
    if nix::unistd::geteuid().as_raw() != 0 {
        eprintln!("skip: root-only ownership classification");
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let ordinary = root.join("src-tree");
    fs::create_dir(&ordinary).expect("ordinary dir");
    nix::unistd::chown(
        &ordinary,
        Some(Uid::from_raw(0)),
        Some(nix::unistd::Gid::from_raw(0)),
    )
    .expect("chown ordinary");
    let meta = fs::symlink_metadata(&ordinary).expect("meta");
    assert!(
        !is_locked_policy("src-tree", &meta),
        "an incidental root-owned ordinary dir must stay agent-editable"
    );
    let cfg = root.join("config");
    fs::create_dir(&cfg).expect("config dir");
    nix::unistd::chown(
        &cfg,
        Some(Uid::from_raw(0)),
        Some(nix::unistd::Gid::from_raw(0)),
    )
    .expect("chown config");
    let meta = fs::symlink_metadata(&cfg).expect("meta");
    assert!(
        is_locked_policy("config", &meta),
        "a declared root-owned policy dir stays locked"
    );
}
