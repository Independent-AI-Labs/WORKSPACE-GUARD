# Specification: Git Guard Installation Procedure (Superseded)

**Status:** SUPERSEDED by
[SPEC-GIT-GUARD-DEPLOYMENT](SPEC-GIT-GUARD-DEPLOYMENT.md). This file records
the retired SUID installation design and is not normative. No implementation or
operator flow may use its `4555`, SUID, `pre-req`, or legacy target directions.

**Date:** 2026-05-18
**Former Status:** DRAFT
**Type:** Specification
**Parent:** [SPEC-GIT-GUARD](SPEC-GIT-GUARD.md)
**Requirements:** [REQ-GIT-GUARD](../requirements/REQ-GIT-GUARD.md) §15 (REQ-GGUARD-140 through REQ-GGUARD-162)

---

## 1. Overview

The SUID git guard is installed exclusively by `sudo make pre-req`. This is the **only** entry point: `make install` does NOT touch the git binary or git guard.

The installation performs three phases:
1. **Install system dependencies** (apt + bootstrap): existing behaviour
2. **Build the Rust guard binary** from source
3. **Relocate real git** and install the SUID guard at `/usr/bin/git`

The user is informed before any git-related changes occur.

---

## 2. Pre-Installation User Notification

Before any git modification, the script shall display:

```
═══════════════════════════════════════════════
 Git Guard Installation (SUID-root)
═══════════════════════════════════════════════

This will:
  • Build the workspace-guard Rust binary from source
  • Relocate /usr/bin/git → /usr/bin/git.original (mode 0700, root-only)
  • Install the guard as /usr/bin/git (mode 4555, SUID root)

After installation:
  • All git commands are validated by the guard
  • Destructive commands (reset, checkout, clean, etc.) are blocked
  • The real git binary is inaccessible without root privileges
  • Only the SUID guard can invoke real git

To uninstall later: sudo make pre-req --uninstall-git-guard
```

The user must confirm by typing `y` (interactive) or pass `--install` / `--ci` for non-interactive modes.

---

## 3. Phase 1: System Dependencies (Existing)

The existing `pre-req.sh` logic for installing system dependencies via apt and bootstrap scripts runs first. This includes checking for and installing:
- `git` package (the real git binary)
- `gcc` / C compiler
- `curl`, `tar`, `gzip`, `dpkg-deb`
- Playwright browser libraries
- Other system tools

This phase is unchanged from current behaviour.

---

## 4. Phase 2: Build the Rust Guard Binary

### 4.1 Prerequisites Check

The script verifies:
- Rust toolchain is installed (`rustc --version`)
- The source directory exists at `projects/WORKSPACE-GUARD/`
- `Cargo.toml` is present

If Rust is not installed, the script offers to install it via `rustup`:

```
[INFO] Rust toolchain not found. Install via rustup? [y/N]
```

In `--install` mode (non-interactive), the script installs rustup automatically. In `--ci` mode, it fails with a clear error.

### 4.2 Build Process

```bash
cd projects/WORKSPACE-GUARD

# musl (static) is the only build target; a missing toolchain is a
# hard provisioning error, never an unreported dynamic gnu build.
if ! rustup target list --installed | grep -q musl; then
    echo "[ERROR] musl target not installed: run the host bootstrap (rustup target add x86_64-unknown-linux-musl)" >&2
    exit 1
fi
echo "[INFO] Building statically linked binary (musl)..."
<unprivileged-controlled-build-env> cargo +<pinned-toolchain> build \
  --config git-guard/.cargo/config.toml \
  --manifest-path git-guard/Cargo.toml --package workspace-guard \
  --bin workspace-guard --locked --frozen --offline --release \
  --target x86_64-unknown-linux-musl <exact-mode-feature>
GUARD_BIN="git-guard/target/x86_64-unknown-linux-musl/release/workspace-guard"
```

Before Cargo executes dependency code, a metadata-only gate compares the exact
normal/build/proc-macro closure and features for the selected mode with
`git-guard/dependency-closure.json`, verifies lockfile/source checksums, and
rejects forbidden source forms or duplicate versions. Cargo uses only the trusted
read-only offline source store. The build runs without root, network, or write
access outside `git-guard/target`; root resumes only for artifact verification
and installation.

### 4.3 Build Verification

After build completes, the script verifies:
- The binary is a no-follow regular file at the exact expected target path.
- ELF architecture/target is pinned x86-64 and type is static PIE.
- `GNU_RELRO` exists and covers relocation state.
- `GNU_STACK` is non-executable.
- Stack-protection evidence matches the pinned toolchain verifier contract.
- No `PT_INTERP` or dynamic dependency exists.
- The release artifact is stripped and was built with panic abort and checked
  release arithmetic under the trusted profile/flag manifest.
- A cryptographic digest is recorded for installation identity.

The build rejects inherited compiler/linker/target/wrapper flags before Cargo is
run. Missing tools, unsupported required flags, malformed or ambiguous verifier
output, and every property failure abort before installation.

After copying, the installer verifies the destination's no-follow regular-file
identity, expected ownership/mode, digest equality with the verified source, and
the complete ELF property set again. File capabilities are applied only after
that destination verification. Any replacement or mismatch aborts without
labeling the destination privileged.

---

## 5. Phase 3: Relocate Real Git and Install Guard

### 5.0 Pre-Flight: Detect Alternative Git Installations

Before modifying `/usr/bin/git`, the script scans for alternative git binaries that would bypass the guard:

```bash
for path in /snap/bin/git /usr/local/bin/git ~/.nix-profile/bin/git; do
    if [[ -x "$path" ]]; then
        echo "[WARN] Alternative git found at $path: this bypasses the guard"
        echo "       The guard only protects /usr/bin/git (the canonical path)"
    fi
done
```

This is informational only. The guard does not attempt to disable snap, nix, or user-installed binaries: it protects the system git path.

### 5.1 Pre-Flight: Health Check and Reconcile

Before modifying `/usr/bin/git`, `make install-guard` (via `bootstrap-workspace-guard install-only`) builds the guard binary, then runs `guard_install_drift_reasons()`.

**Healthy** (no drift) - skip installation:
```
[INFO] Git guard healthy; nothing to do.
```

**Drifted** - reconcile in place (no separate recovery script):
```
[WARN] Git guard drift detected; reconciling:
  - legacy file capabilities on /usr/bin/git (must be empty for ambient delivery)
  - pam_cap ambient grant missing in /etc/security/capability.conf
  ...
[INFO] Reconciling git guard installation...
```

Drift dimensions checked (capability mode): `/usr/bin/git.original` mode 0700; `/usr/bin/git` mode 0755 with no file caps; installed binary sha256 matches built binary; `dpkg-divert` active for `/usr/bin/git` and `/usr/lib/git-core/git`; `/usr/lib/git-core/git` is a symlink to `/usr/bin/git` with `/usr/lib/git-core/git.distrib` at 0700 root:root; `pam_cap` ambient grant in `/etc/security/capability.conf` with `^cap_*` IAB prefix; `auth optional pam_cap.so defer` in `/etc/pam.d/common-auth` (not `session` - pam_cap is auth-only); no stale `session optional pam_cap.so` lines; apt hook present; immutable flags on `/usr/bin/git` and `/usr/bin/git.original`.

### 5.1.1 pam_cap ambient delivery (capability mode)

Under `PR_SET_NO_NEW_PRIVS`, file capabilities on `/usr/bin/git` are ignored. The guard requires **ambient** capabilities (`CapAmb`) at exec time. Delivery uses `libpam-cap`:

1. **`/etc/security/capability.conf`** - managed block with `^`-prefixed caps per user/uid, e.g. `^cap_setpcap,^cap_chown,... agent` (the `^` marks ambient in the IAB tuple; plain `cap_*` sets inheritable only and is insufficient). The block must appear **before** any catch-all rule such as `none *` (capability.conf is first-match).
2. **`/etc/pam.d/common-auth`** - append `auth optional pam_cap.so defer` for sshd/login paths. Do **not** add `session optional pam_cap.so`; pam_cap provides only an auth module.
3. **`/etc/pam.d/su`** - insert `auth optional pam_cap.so defer` **before** `pam_rootok.so`. Root `su - user` succeeds at `pam_rootok` (sufficient) and never reaches `@include common-auth`, so pam_cap in common-auth alone is insufficient for install verify and root-initiated `su -`.
4. **Verify** - `su - <agent> -c 'grep CapAmb /proc/self/status'` must be non-zero before the install is considered healthy.

`make check-guard` reports `HEALTHY`, `DRIFTED`, or `NOT INSTALLED` with the same drift list. Fix: `sudo make install-guard` from a root session where `NoNewPrivs=0` (not from an agent shell with NNP set).

First-time install still prompts `[y/N]`; reconcile skips the prompt when `/usr/bin/git.original` already exists.

### 5.2 Freeze the real git and configure dpkg-divert

The real apt git is frozen into the root-only sealed tree, and a dpkg diversion keeps the `git` package from overwriting the guarded `/usr/bin/git` during `apt install git`, `apt upgrade`, or `apt dist-upgrade`:

```bash
# Sealed tree (0700 root:root)
install -d -m 0700 -o root -g root /usr/lib/workspace-guard/sealed
install -d -m 0700 -o root -g root /usr/lib/workspace-guard/sealed/pkg

# Freeze the real git (0700 root:root)
cp /usr/bin/git /usr/lib/workspace-guard/sealed/git
chown root:root /usr/lib/workspace-guard/sealed/git
chmod 0700 /usr/lib/workspace-guard/sealed/git

# Divert the apt slot to the sealed tree (prevents future apt overwrites)
dpkg-divert --local --divert /usr/lib/workspace-guard/sealed/pkg/git --rename --add /usr/bin/git
chmod 0700 /usr/lib/workspace-guard/sealed/pkg/git
chown root:root /usr/lib/workspace-guard/sealed/pkg/git
```

Any future `apt install git` writes through the diversion to `/usr/lib/workspace-guard/sealed/pkg/git`. Guard-placement correctness is checked against the guard's own sha256 (`is_real_git()`), so a reinstall never freezes a previous guard as the "real git" (that would cause an infinite fork loop).

### 5.2.1 Configure the exec-path diversion

Git prefixes its exec path (`/usr/lib/git-core`) to `PATH` when spawning hooks and child processes, so a hook or tool that runs `git` resolves to `/usr/lib/git-core/git` ahead of `/usr/bin/git`. That path must resolve to the guard; leaving the real binary there lets hook-side and unsandboxed callers bypass it (observed: `fatal: detected dubious ownership` from a caller that never received the guard's `safe.directory` injection).

```bash
# Relocate the real exec-path binary and point the name at the guard
dpkg-divert --local --divert /usr/lib/workspace-guard/sealed/pkg/git-core/git \
    --rename --add /usr/lib/git-core/git
chmod 0700 /usr/lib/workspace-guard/sealed/pkg/git-core/git
chown root:root /usr/lib/workspace-guard/sealed/pkg/git-core/git
setcap -r /usr/lib/workspace-guard/sealed/pkg/git-core/git
ln -sfn /usr/bin/git /usr/lib/git-core/git
```

The `git-*` multi-call symlinks in `/usr/lib/git-core` continue to point at `git` and therefore route through the guard, which normalises `git-<cmd>` to the `git <cmd>` dispatcher form before policy evaluation (REQ-GGUARD-159).

### 5.3 Install the guard: atomic swap

`dpkg-divert --rename` moves the real git out of `/usr/bin/git`, so the guard must be staged and swapped in with a single atomic rename. A plain `cp` leaves a window where `/usr/bin/git` is missing or partially written; a caller in a root-locked repo (`.git` is `root:root` after `gitdir::lock`) then loses the guard's `safe.directory` injection and fails with `dubious ownership`.

This is the deliberate operational coupling: **removing or half-installing the guard breaks agent git**, because the guard's injection is the only thing suppressing git's ownership refusal on a `root:root` `.git`. There is no secondary safety net (no `safe.directory` written into system/global git config); keeping agents working is what the guard is for.

```bash
# Stage next to the target, then swap atomically
cp "$GUARD_BIN" /usr/bin/git.guard
chown root:root /usr/bin/git.guard
chmod 0755 /usr/bin/git.guard
mv -f /usr/bin/git.guard /usr/bin/git   # single rename: no missing/partial window
```

### 5.4 File capabilities and the post-install injection check (host-exec)

The guard is delivered as a file-capability binary rather than SUID:

```bash
setcap cap_chown,cap_dac_override,cap_fowner,cap_setpcap=ep /usr/bin/git
```

`git --version` does not exercise the `safe.directory` injection: a stock or missing `/usr/bin/git` still prints a version. The install therefore also runs, as the agent user via `runuser`, `git -C <workspace-root> rev-parse --show-toplevel` inside a root-locked repo, and rolls back if it reports `dubious ownership`. `scripts/check-guard-host-exec-readonly` repeats the same probe as a read-only drift check.

### 5.5 Remove Older Bash Wrapper (PATH Bypass Mitigation)

The older bash wrapper at `.boot-linux/bin/git` provides a PATH-based bypass of the SUID guard. Since `.boot-linux/bin/` appears in PATH, running `git` would invoke the bash wrapper instead of `/usr/bin/git`.

The script removes this bypass:

```bash
if [[ -f "$PROJECT_ROOT/.boot-linux/bin/git" ]]; then
    rm -f "$PROJECT_ROOT/.boot-linux/bin/git"
    echo "[INFO] Removed older bash wrapper at .boot-linux/bin/git"
    echo "       Use /usr/bin/git (SUID guard) for all git operations"
fi
```

If the user's shell has `.boot-linux/bin/` cached in its hash table, the script also clears it:

```bash
hash -r 2>/dev/null || true
```

### 5.6 Register Apt Post-Invoke Hook

To detect if the git package is reinstalled (which could indicate an attempt to bypass the guard), the script registers an apt hook:

```bash
cat > /etc/apt/apt.conf.d/99git-guard << 'EOF'
DPkg::Post-Invoke { "if dpkg -l git 2>/dev/null | grep -q '^ii' && [ ! -f /usr/bin/git.original ]; then echo '[WARN] Git package changed but git guard not detected. Re-run: sudo make pre-req'; fi"; };
EOF
```

This hook runs after every `dpkg` operation and warns if:
- The `git` package is installed
- But `/usr/bin/git.original` (the guard's marker) does not exist

It does NOT reinstall the guard on its own; it only warns.

### 5.7 Post-Installation Verification

The script runs four checks:

```bash
# Check 1: Guard has correct permissions
GUARD_MODE=$(stat -c '%a' /usr/bin/git)
GUARD_OWNER=$(stat -c '%U:%G' /usr/bin/git)
[[ "$GUARD_MODE" == "4555" && "$GUARD_OWNER" == "root:root" ]]

# Check 2: Real git has correct permissions
REAL_MODE=$(stat -c '%a' /usr/bin/git.original)
REAL_OWNER=$(stat -c '%U:%G' /usr/bin/git.original)
[[ "$REAL_MODE" == "700" && "$REAL_OWNER" == "root:root" ]]

# Check 3: git --version works as current user
sudo -u "$SUDO_USER" git --version >/dev/null 2>&1

# Check 4: git reset --hard is blocked as current user
if sudo -u "$SUDO_USER" git reset --hard >/dev/null 2>&1; then
    echo "[ERROR] Guard did not block git reset --hard"
    exit 1
fi
```

If any check fails, the script attempts rollback (§6).

### 5.8 Agent Git Identity (Root-Provisioned)

See [SPEC-GIT-IDENTITY](SPEC-GIT-IDENTITY.md) for the full per-user design.
**Interim (implemented):** guard install copies local
`config/agent-git-identity` → `/usr/lib/workspace-guard/agent-git-identity`.

That file is **gitignored** (real emails/names must not land in git). On each
host, copy the committed example first:

```bash
cp config/agent-git-identity.example config/agent-git-identity
# edit user.email and user.name for this host
```

Same for the fleet user list (planned per-user provision):

```bash
cp config/home-lock-users.yaml.example config/home-lock-users.yaml
```

Rules:

- Agents never run `git config` for `user.email` / `user.name` (blocked
  for non-root).
- Non-privileged `git.original` exec sets `GIT_CONFIG_GLOBAL=/dev/null`
  and injects `user.*` from the root-owned identity source via `GIT_CONFIG_*`.
- Operators with `euid == 0` (`sudo git` as the **admin** break-glass account)
  keep normal config resolution. Do not rely on `su root` on fleet VMs ,  use
  the provisioned `admin` user via managed sudoers
  ([SPEC-HOST-PROVISION](SPEC-HOST-PROVISION.md)).

Bootstrap (once per VM/image, as root):

```bash
cp config/host-provision.yaml.example config/host-provision.yaml
cp config/home-lock-users.yaml.example config/home-lock-users.yaml
# edit locally (gitignored files ,  never commit real emails/names)

sudo make install-host-stack
```

`install-host-stack` runs `provision-host` (admin account, password gate,
fleet sudo strip, per-user git/SSH, home-lock) then `deploy-guard`.
When `user_management.enabled: true`, `deploy-guard` alone is
**refused** until provision completes.

Legacy per-step bootstrap (still valid when user management is disabled):

```bash
cp config/home-lock-users.yaml.example config/home-lock-users.yaml
sudo make provision-git-identities
sudo make install-home-lock
sudo make deploy-guard
```

After bootstrap, agent commits use the provisioned identity with no
writable git config path.

### 5.9 Exempt-Project Registry Provisioning

`deploy-guard` (via `scripts/install-exempt-registry`) idempotently provisions the host exempt-project
registry (REQ-GGUARD-182, SPEC-GIT-GUARD §6.5). It creates
`/etc/workspace-guard/` as `root:root` exact mode `0755` if absent, and creates
`/etc/workspace-guard/exempt-projects.yaml` as `root:root` exact mode `0644`,
immutable, with a valid empty document (`version: 1`, `exemptions: []`), if
absent. An existing registry is preserved byte-for-byte and only re-verified;
the installer never clobbers operator entries. After creation or repair it
verifies owner, group, mode, non-writability, and the immutable flag and fails
loudly on any unmet invariant.

The read-only health check (`make check-guard-host-exec`) reports registry
owner/group/mode/immutable drift without modifying it. Rollback (§6) and
uninstall (§7) preserve the registry: it is host policy state rather than a git-install
artifact.

---

## 6. Rollback on Failure

If any step in Phase 3 fails, the script attempts to restore the original state:

```bash
rollback_git() {
    echo "[WARN] Installation failed: attempting rollback..."

    # Remove the guard binary
    rm -f /usr/bin/git

    # Restore dpkg-divert so /usr/bin/git returns to dpkg control
    dpkg-divert --rename --remove /usr/bin/git 2>/dev/null || true

    # Restore original git if we copied it
    if [[ -f /usr/bin/git.original ]]; then
        mv /usr/bin/git.original /usr/bin/git
        chown root:root /usr/bin/git
        chmod 0755 /usr/bin/git
        echo "[INFO] Restored /usr/bin/git from git.original"
    else
        echo "[ERROR] Cannot rollback: git.original not available"
        echo "[ERROR] You must manually reinstall git: sudo apt install --reinstall git"
    fi
}
```

If rollback also fails, the script aborts with a clear error message and manual recovery instructions; rollback failure is always reported.

---

## 7. Uninstall Procedure

Triggered by `sudo make pre-req --uninstall-git-guard`:

```bash
# Step 1: Remove the SUID guard
rm -f /usr/bin/git

# Step 2: Remove dpkg-divert (restores /usr/bin/git to dpkg control)
dpkg-divert --rename --remove /usr/bin/git

# Step 3: Restore real git
if [[ -f /usr/bin/git.original ]]; then
    mv /usr/bin/git.original /usr/bin/git
    chown root:root /usr/bin/git
    chmod 0755 /usr/bin/git
    echo "✅ Git guard uninstalled: /usr/bin/git restored"
else
    # git.distrib was created by dpkg-divert: use that
    if [[ -f /usr/bin/git.distrib ]]; then
        mv /usr/bin/git.distrib /usr/bin/git
        chown root:root /usr/bin/git
        chmod 0755 /usr/bin/git
        echo "✅ Git guard uninstalled: restored from git.distrib"
    else
        echo "[ERROR] No git backup found: cannot restore"
        exit 1
    fi
fi

# Step 4: Remove apt post-invoke hook
rm -f /etc/apt/apt.conf.d/99git-guard

# Step 5: Verify
git --version
echo "✅ git --version: $(git --version)"
```
