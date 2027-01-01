# Guard operator commands

Run from the repository or workspace root:

```bash
sudo make guard-up       # idempotent bring-up (provision + guard install as needed)
sudo make guard-refresh  # after pulling guard code (alias: refresh-guard)
make guard-check         # read-only health
sudo make guard-down     # unstage exec policy, then remove shell guard, then git guard
```

`guard-check`, `check-guard-host-exec`, and `shell-guard-check` are read-only
and may be run as a non-root user. Install, refresh, reset, up, and down remain
root-only because they change system state.

Policy and implementation detail: `docs/specifications/`.

## Git tracked-change wipe (root)

Discard tracked index and worktree changes without moving the HEAD pointer:

```bash
sudo git restore --source=HEAD --staged --worktree :/
```

Untracked files remain; `git clean` and `git reset` stay unconditionally
blocked. Every allowed root `sudo_gated` operation, including this wipe, is
recorded to the audit sink as an `event=allow` record before real Git runs
(REQ-GGUARD-021a).

## Deploying the guard stack (`make deploy-guard`)

`sudo make deploy-guard` is the only install path (REQ-SHG-610). It installs
the shell guard, git guard and exempt registry, `workspace-yaml-edit`, and the
binary lock (only if already installed; `INSTALL_LOCK=true` adds it) from one
reviewed revision. It never installs from the working tree.

```bash
git pull --ff-only                       # checkout on main, HEAD == origin/main
sudo make deploy-guard                   # release = origin/main
sudo make deploy-guard REV=<commit>      # rollback: committed ancestor of origin/main
sudo make deploy-guard INSTALL_LOCK=true # also contain the SUID surface
make shell-guard-check                   # compares against the deployed release
cat /usr/lib/workspace-guard/deployed-release
```

Pipeline:

1. The checkout must be on `main`, at `origin/main`, with no tracked changes.
   The agent git identity must exist: `config/agent-git-identity` in the
   checkout, else the installed `/usr/lib/workspace-guard/agent-git-identity`
   is kept. With neither, the run stops and prints the `cp` command.
2. Root clones REV into `/var/lib/workspace-guard-candidate/WORKSPACE-GUARD`
   (root-owned sources) and runs its `install-git-guard check-host`:
   `setcap`/`getcap` present, host provisioned, installed class is
   `host-exec`. A host the installers would refuse stops here, before the
   build. The checkout owner then runs `make test`, `make test-shell` and the
   release builds there, with the deployed CI at `/opt/workspace-ci`.
3. Root copies in the gitignored host-local config (`agent-git-identity`,
   `host-provision.yaml`, `home-lock-users.yaml`), verifies ownership and
   modes, and seals the tree (`chattr +i`).
4. `scripts/guard-preflight` refuses a release that drops a
   `/usr/lib/workspace-guard/` path the deployed CI still uses
   (`res/provided-host-paths.txt`). Deploy the consumer first
   (`sudo make deploy-ci`). To install anyway:
   `sudo make deploy-guard GUARD_PREFLIGHT_OVERRIDE="<reason, 20+ chars>"`;
   the override is written to `/var/lib/workspace-guard/audit/shell-0.log` first.
5. The tree is published to `/var/lib/workspace-guard/deploy/current`; the
   installers run from there. The run writes `deployed-release` and an audit
   line, then runs `shell-guard-check` and `check-guard-host-exec-readonly`.

The new guards are staged and tested before they replace the live ones. On
failure, both old guards and the previous published tree are put back, and the
output says so. A deploy never falls back to stock Git or stock bash. If the
output says `UNGUARDED`, no guard was active before the run either. After a
power loss or `kill -9` during the swap, rerun the deploy. Podman/QEMU e2e suites
stay separate gates. A fresh host needs `sudo make deploy-ci` first (the
build uses the sealed CI toolchain).

### SSH credential chain and the binary lock

Agent `git push` depends on three things being true at once:

1. The per-user agent runs as `wsgit` rather than root. OpenSSH admits only its own uid
   or root as a peer, so a root-owned agent refuses `wsgit` with
   `uid mismatch: peer euid 997 != uid 0` and no ACL fixes it. Check with
   `journalctl -u workspace-guard-ssh-agent@<user>.service` (REQ-GGUARD-217).
2. The wrapper resolves `/run/workspace-guard-agents/<user>/agent.sock`. The
   caller's own `SSH_AUTH_SOCK` is not used: it lives in a `0700` per-user
   runtime directory `wsgit` cannot traverse.
3. `/usr/bin/ssh` is contained under `git-identity-only`, so a `wsgit` process
   cannot bypass the wrapper allowlist by invoking ssh directly
   (REQ-GGUARD-218).

Item 3 requires the binary lock. **Before installing it**, correct the
`git-ssh-wrapper` entry in the lock: it currently carries `deny-all-non-root`
with a real path, and the wrapper executes as `wsgit`. Installing the lock
unchanged places a deny-all-non-root guard at the wrapper's own path and bricks
the transport.

`sudo make deploy-guard INSTALL_LOCK=true` is host-wide: it contains `sudo`,
`pkexec`, `mount` and the rest of the SUID surface. Verify operator `sudo` still
works immediately afterwards. `ssh` and `ssh-add` are neither SUID nor
capability-bearing, so they enter the lock only through
`BINARY_LOCK_EXTRA_PATHS` at sync time, which requires an explicit catalog rule.

Removed targets hard-fail and name `deploy-guard`: `install-shell-guard`,
`install-guard-host-exec`, `install-guard-stack`, `reconcile-guard-host-exec`,
`install-lock`, `install-yaml-edit`.

## Shell guard (`/bin/bash` replacement)

The shell guard installs `workspace-shell-guard` at the resolved bash
path (usrmerge: `/usr/bin/bash`) via `dpkg-divert`, seals the stock
bash as `/usr/lib/workspace-guard/sealed/bash` (0700 root:root, `chattr +i`,
sealed root 0700), and drops an
apt `Post-Invoke` warn hook (`/etc/apt/apt.conf.d/99workspace-guard-shell`).

```bash
sudo make deploy-guard                   # install / reconcile (idempotent, sealed release)
bash scripts/shell-guard-check           # read-only health: OK / DRIFTED / NOT INSTALLED
sudo bash scripts/uninstall-shell-guard  # restore stock bash byte-identical
```

While the guard is live, root and non-root automation use guarded `/bin/bash`.
Command strings and untrusted scripts are scanned for both. The backing
sealed `/usr/lib/workspace-guard/sealed/bash` interpreter is a guard
implementation detail rather than an automation interface. Runs through the guard use
environment scrubbing and sealed-memfd staging:
the check resolves the repo root explicitly from its first argument,
`SHG_REPO_ROOT`, or its own script path (under memfd staging `$0` is
a `/proc/self/fd/<n>` path; the guard publishes the original as
`SHG_SCRIPT_PATH`, REQ-SHG-213: pass the root as an argument
regardless; cwd is never consulted),
resolves `getcap` from `/usr/sbin` by absolute path, and treats an
unreadable 0700 `/usr/lib/workspace-guard/sealed/bash` as the installed
posture (OK-with-note) rather than drift.

Blocked `-c` text and untrusted script bodies include general-purpose
interpreters (`python*`, `perl`, `ruby`, `node`, `php`, `lua`, `awk`, ...;
REQ-SHG-313). Inline forms are never permitted, including `-c`, `-e`, stdin,
heredocs, nested shell payloads, `eval`, and dynamic `source`.

Use `uv` only with an explicit, reviewed, extension-qualified script file,
for example `uv run python tools/check.py`. `uv run python -c` is blocked;
`uv` is a sanctioned launcher rather than permission to execute inline code.
Detection-only arguments such as `command -v python3` are not execution, but
they do not authorize a subsequent interpreter invocation.

The deployed WORKSPACE-CI toolchain lives at `/opt/workspace-ci`, under the
root-owned `/opt` parent. Its root ownership, fixed modes, and immutable flags
make its scripts trusted-tier inputs. Agent-owned workspace paths are never
deployment trust anchors.

Drift repair: `shell-guard-check` exits 1 on drift (missing hook,
stale binary hash, relaxed `.real` mode, missing caps). Re-run
`sudo make deploy-guard`; it reconciles all of it.

Fail-closed recovery (guard binary lost its caps; every new non-root shell
exits 3). Root is exempt from the `AT_SECURE` gate
(`src/shell_guard/main.rs:439`) and is unconfined break-glass, so root shells
keep working in exactly that state. Recover with a reviewed release:

```bash
sudo make deploy-guard
```

There is no working-tree install. Staging a checkout script into a root-owned
directory launders its provenance and would run unreviewed code as root
unscanned. That path was removed; see AUDIT-HARDENING-2026-11 HG-16.

## Policy YAML edits

Locked policy YAMLs are edited via the sudo-gated `workspace-yaml-edit`
binary (see `docs/specifications/SPEC-YAML-EDIT.md`). Field specs are
separated by `;` (so values may contain spaces); list fields use
brackets (`paths=[a,b]`, single-element `paths=[x]`):

```bash
sudo make yaml-add      FILE=config/quality_exceptions.yaml KEY=exceptions FIELDS="hook=pre-commit;added_by=me;reason=<20+ chars>;paths=[src/x.py]"
sudo make yaml-add-block FILE=config/binary_guard_policy_rules.yaml KEY=rules BLOCK=/tmp/rule.yaml
sudo make yaml-remove   FILE=config/quality_exceptions.yaml KEY=exceptions FIELDS="hook=pre-commit;paths=[src/x.py]"
sudo make yaml-set      FILE=config/coverage_thresholds.yaml KEY=unit.threshold VALUE=80
sudo make yaml-set-item FILE=config/shell_guard_policy.yaml KEY=patterns MATCH="id=alt-shell" FIELD=hint VALUE="<text>" YAML_FLAGS=--string
sudo make yaml-bootstrap FILE=config/file_length_limits.yaml KEY=max_file_bytes VALUE=262144
sudo make yaml-unset    FILE=config/required_hooks.yaml KEY='hooks[].safety'
sudo make yaml-remove-comment FILE=config/required_hooks.yaml VALUE='Safety-tier hooks (installed even at POC tier, mandatory always)'
sha256sum config/obsolete-policy.schema.yaml
sudo make yaml-delete FILE=config/obsolete-policy.schema.yaml EXPECT_SHA256=<reviewed-digest>
make yaml-get           FILE=config/coverage_thresholds.yaml KEY=unit.threshold
make yaml-list          FILE=config/quality_exceptions.yaml KEY=exceptions
make yaml-validate      FILE=config/quality_exceptions.yaml
```

Useful flags: `--dry-run` (print a unified diff, no install, no root
needed), `--allow-no-match` (remove: no-match exits 0), `--string`
(set: force string typing).

`yaml-add-block` appends a list item whose field is itself a
collection (e.g. a sequence of mappings) that the scalar field-spec
grammar cannot express; `BLOCK` names a file holding exactly one YAML
mapping, which is parsed fail-closed before the target is touched.

Payload isolation (REQ-YE-403): the recipes read `FILE`, `KEY`, `VALUE`, and
`FIELDS` from the exported environment at runtime; the payload is never
interpolated into the scanned shell command text. A value containing an
interpreter alternation (`...|awk...`) or an inline-shell spelling is therefore
not blocked by the shell guard, which is required to edit the shell-guard
policy and matrix themselves.

## Exempt projects (CI contract)

A repository inside the workspace root normally must carry the three
AUTO-GENERATED WORKSPACE-CI hooks or `commit`/`push` fails closed with exit 4
("hooks unusable"). To authorise an exception (scratch/POC trees, third-party
mirrors) without weakening the guard, register the project in the root-owned
exempt registry. The guard skips only the CI quality-contract and hook layer for
that path (REQ-GGUARD-180); destructive-command, config-key, environment,
`.git`-lock, and protected-destination rules stay in force, and every honored
exemption is audited as `event=exempt` (REQ-GGUARD-181).

```bash
# one-time host provisioning (also done by make deploy-guard)
sudo make install-exempt-registry

# enrol a project (canonical absolute path)
sudo make yaml-add FILE=/etc/workspace-guard/exempt-projects.yaml KEY=exemptions \
  FIELDS="path=<workspace-root>/projects/<name>;reason=<20+ chars>;added_by=<operator>"

# remove
sudo make yaml-remove FILE=/etc/workspace-guard/exempt-projects.yaml KEY=exemptions \
  FIELDS="path=<workspace-root>/projects/<name>"
```

The registry lives at `/etc/workspace-guard/exempt-projects.yaml` (`root:root`
`0644`, `chattr +i`, root-owned parent chain); the guard ignores any
non-root-owned or drifted copy. It is **not** the WORKSPACE-CI tier registry
(`workspace/config/project_enforcement.yaml`): `tier: poc` still installs the
safety-subset hooks, and `tier: vendored` remains blocked by the guard's
anti-bypass rule unless the path is also registered exempt here.

## Exclusive execution posture

The host is moving to a deny-by-default, kernel-enforced execution posture
([SPEC-EXEC-POLICY](specifications/SPEC-EXEC-POLICY.md),
[REQ-EXEC-POLICY](requirements/REQ-EXEC-POLICY.md)). Operator steps:

Each concern has one owner and the session runs only when every owner is
verified; there is no state in which it runs unenforced. Operator steps:

- One boot change enables two lanes: append `bpf` to the kernel LSM list and
  add `lockdown=integrity`, preserving the existing entries in order, then
  reboot once.
- Raise YAMA to the ptrace lane: `ptrace_scope=2`.
- Seed the reviewed allowlist once through the secure editor into
  `config/exec_allowlist.yaml` (`yaml-bootstrap` for `version` and `deny`,
  then `yaml-add` per allowlisted binary; `install-exec-policy` prints the
  exact commands and the reviewed seed set).
- `sudo make install-exec-policy` **stages** the loader, program, pinned map
  seed, AppArmor profile, session gate, unit, and drop-in, and leaves state
  `unarmed`. If the loader/BPF object or the policy is absent it warns and
  leaves the posture unarmed.
- `make check-exec-policy` is read-only: `NOT INSTALLED` (exit 2),
  `NOT ARMED` (exit 0 with a warning), `OK` (exit 0), or `DRIFTED` (exit 1).
- `sudo make enable-exec-policy CONFIRM=1` is the **only** arming step. It
  refuses without `CONFIRM=1`, requires the staged layers, the seeded policy,
  and every lane owner verified (exec `bpf`, fs `apparmor`, ptrace `yama`,
  kernel `lockdown`, caps `capability`), runs a denial canary, and stays
  unarmed on canary failure. Arming writes the readiness manifest; `sudo make
  disable-exec-policy` removes it and returns to `unarmed`.
- While unarmed the agent session refuses to start (fail-closed); it never
  runs unenforced.
- `guard-up`/`guard-refresh` stage the posture (warn-only, never arm);
  `guard-check` reports it; `guard-down` unstages it.
- Root remains break-glass and unconfined. If an over-restrictive policy
  wedges a session, recover from an unconfined root shell: `sudo make
  disable-exec-policy` and stop the loader.

Use `yaml-bootstrap` once to create a missing top-level scalar key; it
rejects keys that already exist. Use `yaml-set` for subsequent updates.

`yaml-unset` accepts ordinary dotted mapping paths and `[]` list wildcards.
For example, `hooks[].safety` requires `hooks` to be a non-empty sequence,
every item to be a mapping, and every item to contain `safety`. Any malformed
branch or missing field aborts the whole operation without changing the file.

`yaml-remove-comment` compares literal text only. It removes standalone YAML
comment lines after indentation, the leading `#`, and indentation immediately
following `#` are removed; it
does not use regular expressions and never changes scalar values or inline
comments containing the same text. A missing comment is an error.

`yaml-delete` deletes one regular file only after hashing the no-follow open
file and comparing it with the required reviewed digest. It rejects symlinks,
directories, globs, digest drift, and concurrent path replacement. It does not
delete recursively.

All mutations are forbidden below `/opt`, including `/opt/workspace-ci`.
Edit source policy files and publish deployed artifacts through the release
control plane. Successful rewrites preserve the target's owner, group, mode,
comments, ordering, and unrelated formatting; output has exactly one terminal
newline and no blank line at EOF.

If a file carries the chattr immutable flag (e.g. it is under
WORKSPACE-CI's exemption manifest), the tool clears the flag only for
the atomic rename and restores it immediately after; the file keeps
its flags across every edit. Never `chattr -i` a policy file by hand.

## Migration from config-lock.sh

The old `scripts/config-lock.sh` (chattr/timed unseal) is removed, and
the awk-based `scripts/exemption.sh` that first replaced it has been
superseded by `workspace-yaml-edit`. To migrate repos that still carry
chattr-locked YAML policy files:

```bash
sudo find <repo>/config -maxdepth 1 -name '*.yaml' \
  -exec chown root:root {} + -exec chmod 0644 {} +
```

Keep any existing `chattr +i` flags in place: `workspace-yaml-edit`
preserves them, and WORKSPACE-CI's `validate_exemption_file` requires
the immutable bit on manifest files. After ownership migration, the
guard's glob ownership lock keeps files root-owned and all edits go
through `workspace-yaml-edit`.
