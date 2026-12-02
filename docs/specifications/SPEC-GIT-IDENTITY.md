# Specification: Per-User Git Identity and SSH

**Date:** 2026-07-14
**Status:** DRAFT (implementation in progress)
**Type:** Specification
**Parent:** [SPEC-GIT-GUARD](SPEC-GIT-GUARD.md)
**Related:** [SPEC-HOME-LOCK](SPEC-HOME-LOCK.md), [SPEC-GIT-GUARD-INSTALL](SPEC-GIT-GUARD-INSTALL.md)
**Amended by:** [SPEC-GIT-WSGIT](SPEC-GIT-WSGIT.md) section 6 (2026-11-28)

---

## Amendment 2026-11-28: the wrapper loses its capability

[SPEC-GIT-WSGIT](SPEC-GIT-WSGIT.md) removes `cap_dac_override=ep` from
`git-ssh-wrapper` and runs real Git as the unprivileged `wsgit` identity. Two
rows of the design summary below are superseded:

| Concern | Was | Now |
|---------|-----|-----|
| Git → SSH transport | wrapper with file-cap `cap_dac_override` | wrapper with **no** file capability, euid `wsgit` |
| Key access | wrapper reads root `0600` keys via `CAP_DAC_OVERRIDE` | wrapper **cannot** read key material at all |

The second row is the consequence that must be designed for rather than glossed over.
The wrapper-spawned `ssh-agent` flow in section 5.2 loads the key with
`ssh-add -` on stdin. That requires reading the root-owned `0600` key. An
uncapped `wsgit` wrapper cannot do it.

The operator decision is **agent socket only**: no private-key ACL is granted to
`wsgit`. Therefore the key must already be loaded into an agent that `wsgit` can
reach, and the wrapper must forward that socket instead of spawning its own.

Required mechanism (steps 1 to 4 implemented 2026-12-01; see the correction
below):

1. Provisioning loads each fleet user's key into a **persistent per-user
   ssh-agent that runs as `wsgit`**. The socket directory is root-owned `0711`
   with `user:wsgit:--x`; the socket carries `user:wsgit:-w-` for connect access
   only. The key file stays `0600 root:root` and never becomes `wsgit`-readable.
2. The guard forwards `SSH_AUTH_SOCK` only for `fetch`, `push` and `ls-remote`.
   The wrapper does not use the forwarded value; it resolves the provisioned
   socket for the origin user itself.
3. The wrapper stops spawning its own agent and stops reading key files. It
   passes `-o IdentityAgent=<provisioned sock>`, with `IdentityFile` naming the
   key pair so ssh reads the adjacent world-readable `.pub`.
4. `UserKnownHostsFile` moves to the persistent `wsgit`-owned `0o700` directory
   under `/var/lib/workspace-guard-wsgit` rather than tmpfs `/run`.

**Correction 2026-12-01.** Step 1 originally specified a **root-owned** agent.
That is unimplementable with stock OpenSSH: `ssh-agent` checks the connecting
peer with `getpeereid` and admits only its own uid or root, so a root-owned
agent refuses `wsgit` regardless of any ACL. The observed refusal was
`uid mismatch: peer euid 997 != uid 0`. The agent must run as the uid that
connects to it. Root still creates the directory, sets the ACL and loads the
key, because root is exempt from the peer check.

The consequence is that key material resides in a `wsgit`-owned address space.
That residual is bounded by Yama and is recorded as S20 in
[SPEC-GIT-WSGIT](SPEC-GIT-WSGIT.md) 6.1. At the `ptrace_scope=2` required by
REQ-EXEC-121 it is equivalent to the root-owned arrangement.

The per-invocation key loan alternative is still rejected: the guard holds
`CAP_DAC_OVERRIDE`, and copying the key into `wsgit`-owned tmpfs for the call
reintroduces a window in which key material is `wsgit`-readable on disk.

A further consequence is that the wrapper's argv and host allowlist is not a
boundary on its own. Once `wsgit` can reach the socket, any `wsgit` process
could invoke ssh directly against it. `/usr/bin/ssh` is therefore contained
under a policy that constrains only the Git identity (S19, SPEC-GIT-WSGIT 6.1
step 7).

The argv allowlist, host allowlist and anti-fabrication rules are unchanged.

---

## 1. Problem

The interim `agent-git-identity` file under `/usr/lib/workspace-guard/` supplies
**one** `user.name` / `user.email` pair for every non-root UID. Fleet hosts may
run multiple guarded UNIX accounts (`agent`, `builder`, …), each needing distinct
commit metadata and SSH credentials for `git fetch` / `git push`.

Agents must **never** configure identity themselves (`git config user.*` is
blocked for non-root). Private SSH keys cannot be root-locked inside
`~/.ssh/id_*` and still work with stock OpenSSH as the connecting user: OpenSSH
requires the key file to be owned by the session user with mode `0600`.

---

## 2. Design summary

| Concern | Mechanism |
|---------|-----------|
| Commit `user.name` / `user.email` | Guard reads root-locked `$HOME/.gitconfig` per `getuid()`, injects via `GIT_CONFIG_*`; `GIT_CONFIG_GLOBAL=/dev/null` |
| SSH private keys | Root generates and stores under `/usr/lib/workspace-guard/ssh-keys/<user>/id_ed25519` (mode `0600`, root-owned) |
| Git → SSH transport | Guard injects `GIT_SSH` → `/usr/lib/workspace-guard/git-ssh-wrapper` (**no** file capability, euid `wsgit`). `GIT_SSH_COMMAND` is never injected into the confined child: Git passes it through a shell, which the empty bounding set refuses. See the amendment above and SPEC-GIT-WSGIT 6.1 |
| Anti-fabrication | `~/.ssh` dir root-owned `0755`; `ssh-keygen` denied (binary lock); user `GIT_SSH*` stripped; drift CRITICAL on user-owned `~/.ssh/id_*` |
| Fleet registry | `config/home-lock-users.yaml` (gitignored; copy from [home-lock-users.yaml.example](../../config/home-lock-users.yaml.example)) |

```mermaid
flowchart LR
    subgraph provision [Root bootstrap once]
        P[provision-user-git-identity]
        P --> K["ssh-keys/USER/id_ed25519"]
        P --> G["~USER/.gitconfig"]
        P --> C["~USER/.ssh/config"]
        P --> L[install-home-lock]
    end
    subgraph runtime [Non-root git via guard]
        U[UNIX user] --> GU[workspace-guard]
        GU --> ID["read locked .gitconfig"]
        GU --> WR[git-ssh-wrapper]
        GU --> GO[git.original]
        WR --> SSH[/usr/bin/ssh]
    end
    G -.-> ID
    K -.-> WR
```

---

## 3. Fleet user registry

`config/home-lock-users.yaml` lists UNIX accounts and their commit identity.
**This file is gitignored** (contains real emails). Commit only
[config/home-lock-users.yaml.example](../../config/home-lock-users.yaml.example);
on each host:

```bash
cp config/home-lock-users.yaml.example config/home-lock-users.yaml
# edit git_name / git_email per fleet user
```

Example shape:

```yaml
version: 1
users:
  - name: agent
    git_name: "Example Agent"
    git_email: agent@example.local
```

Add entries for each guarded login user on a host. `install-home-lock` and
`scripts/provision-user-git-identity` expand paths as `~<name>/...` for every
listed user (not only the installer's `$HOME`).

---

## 4. Root provisioning

**Script:** `scripts/provision-user-git-identity`  
**Make targets:** `make provision-git-identities`, `make provision-host`,
`make install-host-stack`

Preferred: full host bootstrap ([SPEC-HOST-PROVISION](SPEC-HOST-PROVISION.md)):

```bash
sudo make install-host-stack
```

Manual per-user provision:

```bash
sudo make provision-git-identities --admin-from config/host-provision.yaml
sudo make install-home-lock
sudo make deploy-guard
```

The `--admin-from` flag provisions the break-glass admin account from
`host-provision.yaml` even when admin is not listed in `home-lock-users.yaml`.

Per user in `home-lock-users.yaml`:

1. `ssh-keygen -t ed25519 -N "" -C "<git_email>"` →
   `/usr/lib/workspace-guard/ssh-keys/<user>/id_ed25519` (skip if exists)
2. Write `~<user>/.gitconfig` with `[user] name` and `email`
3. Write `~<user>/.ssh/config`:

   ```ini
   Host *
       IdentitiesOnly yes
       IdentityFile /usr/lib/workspace-guard/ssh-keys/<user>/id_ed25519
       StrictHostKeyChecking accept-new
   ```

4. `install-home-lock` applies root ownership and modes
5. Operator registers `<user>/id_ed25519.pub` on the git host (manual)

**Deprecates:** machine-wide `/usr/lib/workspace-guard/agent-git-identity` and
repo file `config/agent-git-identity` (gitignored; interim until per-user
provision lands). Committed template:
[config/agent-git-identity.example](../../config/agent-git-identity.example).

**Fallback identity file (optional):** `/usr/lib/workspace-guard/identities/<username>`
(key=value format, same allowed keys as today) if `.gitconfig` is missing.

---

## 5. Guard runtime behaviour

### 5.1 Commit identity (non-privileged)

On `execve` to `git.original` when `geteuid() != 0`:

1. Resolve `getuid()` → `User::from_uid` → `$HOME`, username
2. Parse `$HOME/.gitconfig` `[user]` section (only `user.email`, `user.name`)
3. Require file `st_uid == 0` (defense-in-depth)
4. Set `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_SYSTEM=/dev/null`
5. Inject parsed values via `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_*` / `GIT_CONFIG_VALUE_*`
6. Also inject `safe.directory=*` and `core.fsmonitor=` (disables fsmonitor RCE
   vectors from a malicious `.git/config`; does **not** set `core.hooksPath`)
7. **Hook execution:** agent git uses the repository default hook directory
   (`.git/hooks/`). The guard does **not** inject `core.hooksPath`. Hook
   hijack is prevented by: (a) blocking `git -c core.hooksPath=...` and
   `git config core.hooksPath` for non-root; (b) root-owned locked hooks under
   `.git/hooks/` ([SPEC-GIT-GUARD-HARDENING](SPEC-GIT-GUARD-HARDENING.md) §11.7);
   (c) home-lock on `~/.gitconfig` so agents cannot redirect hooks globally.

When `geteuid() == 0` (operator `sudo git`): skip nulling global config; inject
only `safe.directory` (existing privileged branch).

### 5.2 SSH wrapper injection (non-privileged)

Guard injects into the real Git child env. The user cannot override these: the
variables are not in the `config/git_guard_environment.yaml` `allowed` list, and
the caller's copies are dropped before injection.

For the confined `wsgit` child:

```
GIT_SSH=/usr/lib/workspace-guard/git-ssh-wrapper
WORKSPACE_GUARD_ORIGIN_USER=<origin user>
```

`GIT_SSH_COMMAND` is deliberately absent. Git passes it through a shell, and in
the confined child that shell is the capability-bearing guarded bash, which the
empty bounding set refuses with execve EPERM. `GIT_SSH` is exec'd directly and
carries no argv, so the origin user travels in the guard-owned variable above.

**Wrapper (binary `workspace-git-ssh`):**

- Resolve the origin user from `--origin-user` (privileged form) or
  `WORKSPACE_GUARD_ORIGIN_USER` (confined form), then map it to
  `/usr/lib/workspace-guard/ssh-keys/<user>/id_ed25519`
- Reject missing keys and path escape
- Validate argv against the git transport allowlist: only
  `ssh [-p port] [-o SendEnv=GIT_PROTOCOL] [-4|-6] user@host <cmd>` with
  user/host inside `config/git_ssh_allowlist.yaml` and `<cmd>` a quoted
  `git-upload-pack`/`git-receive-pack` with a safe path charset
- As the Git identity, resolve the provisioned socket
  `/run/workspace-guard-agents/<user>/agent.sock` and never read key files. As a
  non-`wsgit` caller, keep the load-into-agent path for its own uid
- `exec` `/usr/bin/ssh` with `-F /dev/null -o IdentitiesOnly=yes
  -o IdentityFile=<key pair> -o IdentityAgent=<sock>` plus the validated args.
  `IdentityFile` names the pair rather than the `.pub`: ssh reads the adjacent
  world-readable public half and takes the private operation from the agent
- Installed with **no** file capability. `/usr/bin/ssh` is contained under
  `git-identity-only` so the allowlist is enforced rather than merely asserted
  (REQ-GGUARD-218)

`core.sshCommand` remains blocked for non-root ([config/git_guard_config_keys.yaml](../../config/git_guard_config_keys.yaml)).

### 5.3 What agents cannot do

- `git config user.email` / `user.name` (sudo-gated keys)
- `git config core.sshCommand` (dangerous key)
- Override or reuse commit authorship: `commit --author`, `--reset-author`,
  `-C`/`--reuse-message`, `-c`/`--reedit-message`, and `--date` (sudo-gated,
  REQ-GGUARD-056)
- Set `GIT_SSH` / `GIT_SSH_COMMAND` / `GIT_AUTHOR_*` / `GIT_COMMITTER_*` /
  `GIT_AUTHOR_DATE` / `GIT_COMMITTER_DATE` (removed before real Git rather than merely
  warned about, REQ-GGUARD-070)
- Run `ssh-keygen` (binary lock `deny-non-root`)
- Create `~/.ssh/id_*` (`.ssh` directory root-owned `0755`, with user write denied)

### 5.4 Nested guard invocations

Git exports `GIT_AUTHOR_NAME`, `GIT_AUTHOR_EMAIL`, `GIT_AUTHOR_DATE`, and
`GIT_EDITOR` into the environment of its hooks. Every `git` call a hook then
makes re-enters the guard, which sees those names, removes them, and would
repeat the removal diagnostic for each. The guard therefore injects the
canonical `WORKSPACE_GUARD_SESSION` marker into every `git.original` child
(caller copies are discarded, one canonical value injected). A guard
invocation that inherits the marker writes byte-exact evidence for each removed
name to the audit sink but does not echo it to stderr or the controlling
terminal, so one commit cannot flood the caller through every nested `git`
call. Stripping and enforcement are unchanged, and a genuine session-root
override such as `GIT_AUTHOR_NAME=... git commit` still warns on both stderr
and `/dev/tty` (REQ-GGUARD-070, REQ-GGUARD-074).

---

## 6. Home-lock integration

See [SPEC-HOME-LOCK](SPEC-HOME-LOCK.md) §3.1. For each user in
`home-lock-users.yaml`, lock:

| Path | Mode |
|------|------|
| `~user/.gitconfig` | 0644 |
| `~user/.config/git/config` | 0644 |
| `~user/.gitconfig.local` | 0644 |
| `~user/.ssh/config` | 0644 |
| `~user/.ssh/authorized_keys` | 0600 |
| `~user/.ssh/known_hosts` | 0644 |
| `~user/.ssh` (directory) | 0755 root:root |

Explicit `/root/...` entries remain for the operator account.

**Drift:** `home-drift-check` shall emit CRITICAL if any `~user/.ssh/id_*` file
exists and is not owned by root under `/usr/lib/workspace-guard/ssh-keys/`
(user-fabricated key bypass).

---

## 7. Testing

| Layer | Coverage |
|-------|----------|
| Unit | Per-user `.gitconfig` parse; reject non-root-owned; wrapper path allowlist |
| bats | `~agent/` home-lock expansion; drift on rogue `id_ed25519`; host-provision sudo strip |
| Podman Tier 3 | `provision-host` + `agent`; commit shows configured `git_email`; push uses wrapper |

---

## 8. Non-goals

- Wrapping `/usr/bin/ssh` globally (git transport only)
- GPG / `user.signingkey`
- Automatic deploy-key registration on GitHub/GitLab
- Per-repo identity overrides (fleet identity is per UNIX user)