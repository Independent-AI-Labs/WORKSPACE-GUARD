# Requirements: Shell Guard (bash/sh Command Wrapper)

**Date:** 2026-07-27
**Status:** DRAFT
**Type:** Requirements
**Related Specs:** [SPEC-SHELL-GUARD](../specifications/SPEC-SHELL-GUARD.md)
**Related:** [REQ-GIT-GUARD](REQ-GIT-GUARD.md), [REQ-HOME-LOCK](REQ-HOME-LOCK.md)

---

## Background

The git guard ([REQ-GIT-GUARD](REQ-GIT-GUARD.md)) intercepts destructive
git operations, and the binary lock ([SPEC-BINARY-LOCK](../specifications/SPEC-BINARY-LOCK.md))
contains SUID/cap binaries. Neither layer controls what an AI agent
does through its most powerful tool: the shell itself. The agent's
shell tool runs `<shell> -c <command>` as a non-interactive,
non-login process (opencode resolves the shell from its `shell`
config key, then `$SHELL`, then `bash`/`sh` on Linux). A single
command string can kill the agent supervisor (`pkill`), power off the
host (`shutdown`, `systemctl poweroff`), destroy filesystems
(`mkfs.ext4`, `dd of=/dev/sda`, `wipefs`), or strip the immutability
that protects the guard stack (`chattr -i`).

Config-level mitigations exist in the agent (permission deny
patterns, `tool.execute.before` plugin hooks) but they live in
user-writable config and are trivially bypassed by editing
`opencode.json` or invoking a different client. The shell guard
closes the vector at the binary layer: a compiled Rust binary
installed as a **root-owned replacement at `/bin/bash`** (and
`/bin/sh` where it resolves to bash), with the real shell sealed as
`<path>.real` (mode 0700 root:root). The guard scans every `-c`
command string (and script file content) against a compiled regex
pattern table, blocks known-destructive and output-suppression
idioms anywhere in the text, sanitises the environment, and only
then `execve()`s the real shell with privileges dropped. A non-root agent cannot read or execute the real shell
directly, and cannot bypass the guard by reading its source: it is a
compiled binary rather than a script.

The installation/deployment procedure is specified in
[SPEC-SHELL-GUARD](../specifications/SPEC-SHELL-GUARD.md) §12 and is
handled by `make deploy-guard`.

---

## 1. Scope (REQ-SHG-001 series)

- **REQ-SHG-001**: The program shall provide a Rust binary,
  `workspace-shell-guard`, installed as a root-owned replacement at
  `/bin/bash` with the real bash relocated to
  `/usr/lib/workspace-guard/sealed/bash` under a sealed root of mode
  0700 (owner root:root).

- **REQ-SHG-002**: Where `/bin/sh` is a symlink to bash (or is the
  bash binary), the guard shall also be installed at `/bin/sh`. The
  guard shall select its effective shell personality from
  `basename(argv[0])` (`bash`/`sh`, leading `-` stripped) and shall
  `execve()` the real shell with the original `argv[0]` preserved so
  POSIX-mode and login-shell behaviour are unchanged.

- **REQ-SHG-003**: The guard shall be INSTALLED only at `/bin/bash`
  and `/bin/sh`-resolving-to-bash; every other shell binary shall remain
  outside the guarded pair. Invocation of any other shell from within a
  guarded shell shall be blocked (REQ-SHG-307), so the guarded pair cannot be
  used as a springboard to an unguarded interpreter.

- **REQ-SHG-004**: The block policy shall be data-driven from
  `config/shell_guard_policy.yaml`, compiled into the binary at build
  time via `build.rs`. No policy file is read at runtime.

- **REQ-SHG-005**: A case matrix in `config/shell_guard_policy_matrix.yaml`
  (argv/command-string → `blocked`|`allowed`) shall be validated at
  build time against the compiled policy, mirroring the git guard's
  `git_guard_policy_matrix.yaml` mechanism.

- **REQ-SHG-006**: The guard shall NOT modify, intercept, or replace
  the opencode (or any other agent) configuration. It defends at the
  shell binary layer only. Agent-side permission rules remain an
  independent, complementary layer.

- **REQ-SHG-007**: The guard (or the kernel authority of
  [REQ-EXEC-POLICY](REQ-EXEC-POLICY.md)) shall cover the real `/bin/sh`
  target. Where `/bin/sh` does not resolve to bash, the guard shall be
  installed at the resolved target (for example `dash`), or `/bin/sh`
  shall be repointed to the guarded pair, so that `sh script` and direct
  `execve` of the resolved target are mediated. The direct-exec gap of
  AUDIT-RESIDUAL-COVERAGE D-04 shall be closed.

- **REQ-SHG-008**: The shell guard is a content policy layer of the
  exclusive execution posture rather than the execution authority. The authority
  is the kernel LSM of [SPEC-EXEC-POLICY](../specifications/SPEC-EXEC-POLICY.md).
  Each rule in `config/shell_guard_policy.yaml` shall carry a disposition
  per REQ-SHG-900.

---

## 2. Privileged Execution and Real-Shell Verification (REQ-SHG-100 series)

- **REQ-SHG-100**: The binary shall be installed at `/bin/bash` (and
  `/bin/sh` per REQ-SHG-002) with owner root:root and mode 0755, with
  file capability `cap_dac_override=ep`. It shall NOT be installed
  SUID-root: an `execve()` of the real shell from a SUID-root guard
  would preserve euid 0 and hand every caller a root shell.

- **REQ-SHG-101**: The real shell shall reside at `<path>.real` with
  owner root:root and mode 0700, sealed with `chattr +i` (matching
  the binary lock's `.real` sealing).

- **REQ-SHG-102**: The binary shall detect privileged execution via
  the `AT_SECURE` auxiliary-vector entry (read from
  `/proc/self/auxv`). If `AT_SECURE == 0` (no capability context),
  the binary shall refuse to operate and exit with code 3.

- **REQ-SHG-103**: Before `execve()`, the binary shall verify that
  `<path>.real` exists, is a regular file, is owned by UID 0, and has
  mode exactly 0700. On failure: exit 3 (fail-closed).

- **REQ-SHG-104**: The binary shall call `execve()` with an absolute
  path to `<path>.real`: never `execvp()` or PATH-based lookup.

- **REQ-SHG-105**: The binary shall NOT use `system()`, `popen()`,
  `Command::new("sh")`, or any shell invocation at any point. All
  work is done in-process; the only exec is the final `execve()` of
  the verified real shell.

- **REQ-SHG-106**: Because the guard carries file capabilities and
  not SUID, `execve()` of the non-capability real shell shall drop
  all capabilities automatically. The guard shall NOT call
  `setuid()`/`setgid()` and shall NOT retain any permitted set across
  the exec.

---

## 3. Invocation Parsing (REQ-SHG-200 series)

- **REQ-SHG-200**: The binary shall classify each invocation into one
  of three forms: (a) `-c <string>` command-string execution,
  (b) script-file execution (`bash <file> [args...]`), (c)
  interactive/login shell (no command operand). Form (c) shall pass
  through to the real shell unchanged.

- **REQ-SHG-201**: Argument parsing shall handle combined short flags
  (`bash -xc 'cmd'`), `--` end-of-options, and the
  `bash -c cmd name args...` operand form. The `-c` string operand is
  the argument immediately following the flag bundle containing `c`.

- **REQ-SHG-202**: For form (b), the guard shall open and read the
  script file and scan its content with the same pattern table as
  `-c` strings. If the file is unreadable, the guard shall pass
  through (the real shell will fail identically) and emit a warning
  to   stderr. Script handling is tiered by ownership trust per
  REQ-SHG-211.

- **REQ-SHG-203**: The binary shall reject arguments containing null
  bytes (`\0`) with exit code 2.

- **REQ-SHG-204**: Command strings and script content larger than 1
  MiB shall be rejected with exit code 2 (resource bound).

- **REQ-SHG-205**: Policy matching shall be a **regex pattern
  table** applied to the raw command text (command string or script
  content) as bytes. There is no tokenizer and no AST: each policy
  entry is a `{id, regex, hint}` pattern compiled in from
  `config/shell_guard_policy.yaml`; a match anywhere in the text
  triggers the entry's decision. Patterns shall be matched with a
  byte-oriented regex engine so non-UTF-8 input cannot bypass or
  crash the scan.

- **REQ-SHG-206**: Because there is no tokenizer, **connector
  context shall be encoded in the patterns themselves**. A rule that
  only applies after a pipe spells the pipe in its pattern
  (`\|\s*(tail|head)\b`); a rule that only applies after `||` spells
  it (`\|\|\s*(true|:)\b`). Bare words without the connector
  (`tail file`, `true` after `;`) do not match and stay allowed.

- **REQ-SHG-207**: The scanner shall NOT strip quotes or skip
  comments: a pattern match inside quoted text or a comment blocks
  identically (e.g. `echo "use | tail"` is blocked). These false
  positives are accepted and documented (SPEC-SHELL-GUARD §16);
  automation shall avoid ambiguous raw text.

- **REQ-SHG-208**: Known evasion classes of raw-text matching:
  quote-splitting (`pki''ll`), variable indirection (`$X` holding a
  blocked command), dynamic `eval`, shall be documented as
  residual risks (SPEC-SHELL-GUARD §16). They are NOT closed at this
  layer.

- **REQ-SHG-209**: Prefix commands (`sudo`, `env`, `nice`, ...)
  shall NOT be unwrapped: word-boundary patterns already match the
  command name anywhere in the text (`sudo pkill` matches
  `\bpkill\b`).

- **REQ-SHG-210**: The pattern table shall be data-driven from
  `config/shell_guard_policy.yaml`, compiled into the binary by
  `build.rs`. Adding or changing a rule is a YAML edit plus rebuild;
  no Rust changes.

- **REQ-SHG-211**: Script files shall be classified into two trust
  tiers before scanning, via `open(O_NOFOLLOW)` + `fstat()`:
  - **Trusted tier**: regular file, owned by UID 0, with group and other
    write denied, and one of:
    (a) every parent directory component up to the filesystem root
    likewise root-owned and not group/other-writable; or
    (b) **anchored chain** (REQ-SHG-214): every parent component from
    the script up to a boundary directory is root-owned and not
    group/other-writable, and that boundary directory carries
    `FS_IMMUTABLE_FL` (`chattr +i`). The immutable anchor cannot be
    renamed or replaced by an agent-owned ancestor above it, which
    closes the unlink+recreate attack that plain root ownership under
    an agent-owned parent leaves open.
     Direct trusted scripts are executed by path without raw-text body
     scanning. The trusted tier is a provenance-based execution exemption:
     the agent cannot author or modify the file, and the guard still mediates
     nested `bash`/`sh` command-string invocations. Untrusted scripts and all
     command strings remain fully scanned. Automation shall not invoke the
     backing real interpreter directly.
  - **Untrusted tier**: anything else. The full block policy applies
    to all users including root.
  Invocation context (`-c` vs script vs TTY vs parent process) shall
  NOT be used as a trust signal: the constrained party chooses the
  invocation form, so context-based discrimination is exploitable by
  construction. Ownership provenance is the only trust boundary.

- **REQ-SHG-214**: The anchored-chain trust decision shall read the
  boundary directory's inode flags via the `FS_IOC_GETFLAGS` ioctl
  rather than by spawning `lsattr`. A chain whose topmost root-locked
  directory lacks `FS_IMMUTABLE_FL` shall be Untrusted. The QEMU E2E
  shall cover both directions: unanchored root-owned chain under an
  agent-owned parent (blocked) and immutable-anchored chain
  (blocked for policy violations).

- **REQ-SHG-212**: For untrusted-tier scripts, the guard shall close
  the scan-then-exec TOCTOU race by executing the SCANNED bytes rather than
  the path: content is written to a sealed `memfd`
  (`F_ADD_SEALS`: `SEAL_SHRINK|SEAL_WRITE|SEAL_GROW|SEAL_SEAL`), the
  fd is inherited across `execve()`, and the real shell is invoked
  with `/proc/self/fd/<n>` as the script operand. The observable
  difference (`$0`/`BASH_SOURCE` name the fd path) is documented
  (SPEC-SHELL-GUARD §9.1). Trusted-tier scripts are exec'd by path
  (their content cannot be swapped by the agent).

- **REQ-SHG-213**: When staging a script per REQ-SHG-212, the guard
  shall publish the script's canonical original path to the child as
  `SHG_SCRIPT_PATH`, inserted into the scrubbed environment AFTER the
  allow-list filter so a caller-supplied value is always dropped and
  only the guard can set it. Scripts that resolve sibling files
  (`dirname "$0"`/`BASH_SOURCE`) should prefer it:
  `_SELF="${BASH_SOURCE[0]:-$0}"; case "$_SELF" in /proc/self/fd/*) _SELF="${SHG_SCRIPT_PATH:-$_SELF}";; esac`.

---

## 4. Block Policy (REQ-SHG-300 series)

  - **REQ-SHG-300**: The following commands shall be unconditionally
  blocked anywhere in the command text (word-boundary pattern match),
  for ALL users including root (exit 1). Direct trusted-tier scripts per
  REQ-SHG-211 are exempt from body scanning. `-c` strings and untrusted script
  bodies are never exempt.
  Interactive shells are pass-through per REQ-SHG-200: typed REPL
  input is unscanned.)
  - Process signalling by name: `pkill`, `killall`, `skill`, `snice`
  - Power/session control: `shutdown`, `reboot`, `poweroff`, `halt`,
    `kexec`, `init`, `telinit`, `runlevel` (write forms), `loginctl`
    power actions (`poweroff`, `reboot`, `halt`, `suspend`,
    `hibernate`, `hybrid-sleep`, `soft-reboot`)
  - `systemctl` with a power/session verb (`poweroff`, `reboot`,
    `halt`, `kexec`, `soft-reboot`, `suspend`, `hibernate`,
    `hybrid-sleep`) or `systemctl kill`
  - Filesystem destruction: `mkfs`, `mkfs.*`, `fdisk`, `sfdisk`,
    `cfdisk`, `parted`, `wipefs`, `blockdev --rereadpt`-class
    partition-table rewrites, `swapoff -a`
  - `chattr` with `-i` (immutability strip)
  - `rm` with `--no-preserve-root`
  - `umount`/`mount` targeting a guard-protected path
    (`/usr/lib/workspace-guard`, any `<path>.real` mountpoint)

- **REQ-SHG-301**: `kill` (binary AND shell builtin) shall be blocked
  when its operand text contains a job spec (`%`), a `-1` target
  (process-group `-1` = "all processes"), or a negative PID
  (`-1234`): `kill 1234`, `kill -9 1234`, `kill -TERM 1234 1235`
  are allowed; `kill %1`, `kill -9 -1`, `kill -9 -1234` are blocked.
  Implemented as pattern-table entries over the raw text.

- **REQ-SHG-302**: `dd` shall be blocked when its `of=` operand
  matches a device prefix pattern (`/dev/sd*`, `/dev/nvme*`,
  `/dev/mmcblk*`, `/dev/vd*`, `/dev/mapper/*`, `/dev/disk/*`).
  Raw-text matching has no canonicalisation or `S_ISBLK` runtime
  check; symlink indirection for `of=` is a documented residual
  (SPEC-SHELL-GUARD §16).

- **REQ-SHG-303**: Policy evaluation shall happen BEFORE any exec.
  A blocked invocation shall never reach `execve()`.

- **REQ-SHG-304**: Unknown commands, unknown flags, and unrecognised
  grammar shall pass through (deny-list rather than allow-list). The shell
  itself remains the authority on syntax errors.

- **REQ-SHG-305**: `eval` with a static (fully literal) argument
  string needs no special handling: the literal appears in the raw
  text and the pattern table matches it (`eval 'pkill x'` matches
  `\bpkill\b`). Dynamic `eval` of expanded variables is a documented
  residual risk (SPEC-SHELL-GUARD §16).

- **REQ-SHG-306**: The block message shall include the blocked
  command, the matched policy rule, a timestamp (ISO 8601), the reason
  for the block, and an allowed next step. A root-only route shall be
  labelled as operator only. The message is written to both stderr and
  `/dev/tty` (if openable) so it survives `> /dev/null 2>&1`.

- **REQ-SHG-307**: Invocation of any shell binary OTHER than the
  guarded pair shall be blocked anywhere in the command text (exit 1),
  for ALL users including root. The blocked set shall include at
  minimum: `zsh`, `dash`, `fish`, `nu`, `ksh`, `ksh93`, `mksh`,
  `csh`, `tcsh`, `ash`, `yash`, `rc`, `elvish`, `xonsh`, `pwsh`,
  `powershell`, and `busybox` with a shell applet (`busybox sh`,
  `busybox ash`). Nested invocations of `bash` and `sh` re-enter the
  guard and are allowed. The set shall be data-driven from the
  `blocked_shells` block of `config/shell_guard_policy.yaml`, matched
  by word-boundary pattern anywhere in the text (REQ-SHG-205).

- **REQ-SHG-308**: Command text containing a pipe (`|` or `|&`)
  followed by a member of the `suppression_pipe_sinks` set (`tail`,
  `head`) shall be blocked (exit 1) for ALL users including root, in
  every scanned context (`-c` strings, untrusted script bodies). The
  connector is encoded in the pattern (REQ-SHG-206), so bare
  `tail`/`head` on file operands (not after a pipe) remain allowed:
  they read files, they do not silence a command. Rationale: piping
  command output through a truncation filter discards the failure
  evidence the operator and the audit trail need; the incident
  driver was `make check-push 2>&1 | tail -15` hiding the one
  failing test. The set shall be data-driven from the
  `suppression_pipe_sinks` block of `config/shell_guard_policy.yaml`.

- **REQ-SHG-309**: Command text containing a redirection (`>`,
  `>>`, `N>`, `N>>`, `&>`, `&>>`) whose target is a member of
  `suppression_redirect_targets` (`/dev/null`) shall be blocked
  (exit 1) for ALL users including root, in every scanned context.
  This covers `> /dev/null`, `>> /dev/null`, `2> /dev/null`,
  `&> /dev/null`, and combined forms such as `>/dev/null 2>&1`.
  Rationale: discarding stdout/stderr is the same audit-trail
  destruction as REQ-SHG-308 by a different spelling. Direct trusted-tier
  scripts are exempt from body scanning per REQ-SHG-211. The set shall be
  data-driven from the `suppression_redirect_targets` block.

- **REQ-SHG-310**: Command text containing `||`, `|`, or `|&`
  followed by a member of `suppression_null_commands` (`true`, `:`)
  shall be blocked (exit 1) for ALL users including root.
  `cmd || true` masks a failing exit code; `cmd | true` discards
  stdout. Bare `true`/`:` after `;`, `&&`, or at start-of-input
  masks nothing and remains allowed. The set shall be data-driven
  from the `suppression_null_commands` block.

- **REQ-SHG-311**: The block message for REQ-SHG-308/309/310 shall
  name the matched suppression rule and carry a remediation hint
  from the policy entry, e.g.:
  `BLOCKED: bash -c 'make check 2>&1 | tail -5' (suppress-pipe) (<ts>)`
  `  -> Reason: cutting output off can hide errors.`
  `  -> Instead: run the command without the pipe; ...`

- **REQ-SHG-312**: Every policy pattern shall carry a `scope` field
  (`command` | `script` | `untrusted-script` | `both`, default `both`) selecting the
  invocation contexts the pattern applies to: `-c` command text
  (`command`), script bodies (`script`), or every scanned context
  (`both`). The scope is validated at build time; every pattern
  shall have at least one blocked matrix case in a context its
  scope applies to.

- **REQ-SHG-313**: Invocation of a general-purpose interpreter
  (`python*`, `perl*`, `ruby`, `irb`, `node`, `nodejs`, `deno`,
  `bun`, `php*`, `lua*`, `luajit`, `tclsh`, `wish`, `expect`,
  `Rscript`, `raku`, `julia`, and the `awk` family `awk`/`gawk`/
  `mawk`/`nawk`) in `-c` command text shall be blocked
  (exit 1) for ALL users including root: an interpreter hands the
  caller a full, unscanned command channel and voids every other
  rule. The rule applies to command text and untrusted script bodies.
  Trusted-tier status does not authorize inline code; trusted maintenance
  code must use approved isolated files or a compiled implementation.
  The match shall be **command-position only**: an interpreter name
  blocks at the start of the command text or directly after a command
  separator (`\n`, `;`, `|`, `&`, `&&`, `||`, `$(`, backtick) or a
  launcher word (`sudo`, `doas`, `env`, `exec`, `nice`, `nohup`,
  `setsid`, `stdbuf`, `timeout`, `xargs`, each with optional flags
  and `VAR=value` assignments). Names appearing as intermediate path
  components (`.venv/lib/python3.11/...`) or as arguments to other
  commands (`grep name pyproject.toml`, `command -v python3`) shall NOT
  match. Hyphenated derivatives of interpreter names (`node-gyp`,
  `node-pre-gyp`, `python3-config`) are distinct tool binaries and shall
  NOT match: the interpreter name must be a complete token, and the
  character following it must be neither a word character nor `-`.
  A path-qualified interpreter executable (`/opt/venv/python`,
  `/opt/venv/python3`) IS an invocation: it shall be blocked when it
  carries an inline form (`-c`, `-e`, stdin `-`, `<`, or a heredoc),
  while `/opt/venv/python path/to/script.py` remains permitted. Leading
  `VAR=value` assignments before the interpreter shall not defeat the
  match. `uv run python path/to/script.py` may match only as an approved isolated
  script invocation. `uv run python -c`, `uv run python -`, heredoc/stdin
  payloads, `exec`, `eval`, and equivalent inline forms shall be blocked.
  `uv` is the only sanctioned Python launcher; it does not authorize inline
  code. The same rule applies to every general-purpose interpreter.
  Package-manager lifecycle bodies spawned as `sh -c '<body>'` (e.g. npm's
  `node-gyp rebuild`) arrive as `-c` command text and are scanned in command
  scope; the script-body channel does not apply to them.

 - **REQ-SHG-314**: Inline code shall not be used in any guarded execution
   context. This includes interpreter `-c`/`-e`/stdin forms, heredocs carrying
   program text (quoted and unquoted delimiters alike), path-qualified
   interpreter executables carrying those forms, nested `bash -c`/`sh -c`
   payloads, shell stdin/heredoc delivery (`bash <<'EOF'`), `eval`, dynamic
   `source`, command substitution used as a code channel, and process
   substitution used to deliver executable text. Technology mixing shall use a
   checked-in, extension-qualified isolated script invoked through its
   sanctioned launcher.

 - **REQ-SHG-315**: Every direct subprocess launched by guard-owned Rust code
   shall have an absolute executable path, an explicit argument contract, a
   sanitized environment, a bounded timeout where applicable, and a policy
   classification. Avoidable helpers such as external date formatting shall
   be implemented in Rust instead of invoking a bare system command.

  - **REQ-SHG-316**: Tool-mediated writes and direct process launches that do
    not enter guarded Bash are outside the shell scanner and shall be governed
    by a separate execution-broker/file-write policy.

  - **REQ-SHG-317**: Mutating service- and unit-manager operations shall be
    blocked at command position (exit 1) for ALL users including root, in
    `-c` command text (`scope: command`). Script bodies remain a permitted
    channel, consistent with `alt-interp` and `podman-command`; the exec
    lane owns the binary-hash deny for the script path. The set is
    `systemctl` and `loginctl` with a mutating verb (`start`, `stop`,
    `restart`, `reload`, `reload-or-restart`, `try-restart`,
    `try-reload-or-restart`, `isolate`, `kill`, `clean`, `freeze`, `thaw`,
    `daemon-reload`, `daemon-reexec`, `mask`, `unmask`, `link`, `revert`,
    `enable`, `disable`, `preset`, `preset-all`, `edit`, `reset-failed`,
    `switch-root`, `set-property`, `set-environment`, `unset-environment`,
    `import-environment`, and the `loginctl` session/seat mutators), a bare
    `systemd-run`, and `service <name> <action>` with a mutating action.
    Read-only subcommands (`status`, `show`, `list-*`, `is-*`, `cat`,
    `get-*`, `--version`, `help`, `--status-all`) remain allowed. The match
    shall be command-position only and shall omit the `sudo`/`doas` launcher
    words so an operator's `sudo systemctl ...` remains permitted, while
    `env`/`exec`/`nice`/`nohup`/`setsid`/`stdbuf`/`timeout`/`xargs`
    wrappers still match. Rule id `system-manager-command`.

  - **REQ-SHG-318**: Direct invocation of a system-administration binary
    shall be blocked at command position (exit 1) for ALL users including
    root, in `-c` command text (`scope: command`). Script bodies remain a
    permitted channel, consistent with `alt-interp` and `podman-command`;
    the exec lane owns the binary-hash deny for the script path. The set is:
    `useradd`, `adduser`, `usermod`, `userdel`, `deluser`,
    `groupadd`, `addgroup`, `groupmod`, `groupdel`, `delgroup`, `passwd`,
    `chpasswd`, `gpasswd`, `chsh`, `chfn`, `visudo`, `modprobe`, `insmod`,
    `rmmod`, `depmod`, `cryptsetup`, `dmsetup`, `mdadm`, `losetup`,
    `swapon`, `swapoff`, `umount`, `mount`, `auditctl`, `apparmor_parser`,
    `semanage`, `setenforce`, `crontab`, `at`, `batch`, `systemd-tmpfiles`,
    `udevadm`,
    `setfacl`, `setfattr`, `iptables`, `ip6tables`, `nft`, `ufw`,
    `firewall-cmd`, `ifconfig`, `route`, `nmcli`, `busctl`, `dbus-send`,
    `hostnamectl`, `timedatectl`, `localectl`; plus `ip` with a mutating
    object-verb and `sysctl` in its write form (`-w` or `name=value`).
    Read-only forms (`ip addr show`, `sysctl -a`) remain allowed. The match
    shall be command-position only and shall omit the `sudo`/`doas` launcher
    words so an operator's `sudo <tool>` remains permitted. Rule id
    `system-admin-command`.

  - **REQ-SHG-319**: Port- and file-use kills shall be blocked at command
    position (exit 1) for ALL users including root, in `-c` command text
    (`scope: command`). Script bodies remain a permitted channel, consistent
    with `alt-interp` and `podman-command`; the exec lane owns the binary-hash
    deny for the script path. The set is `fuser` invoked with a `-k`-bearing
    option (including bundled forms such as `-km` and a path-qualified
    binary), and a `lsof`, `ss`, or `netstat` listing piped, directly or
    through `xargs`, into `kill`. Read-only queries (`fuser <file>`,
    `lsof -i:<port>`) remain allowed. The match shall be command-position
    only and shall omit the `sudo`/`doas` launcher words so an operator's
    `sudo fuser ...` remains permitted, while the `env`/`exec`/`nice`/
    `nohup`/`setsid`/`stdbuf`/`timeout`/`xargs` wrappers still match. Rule id
    `port-kill`.

  - **REQ-SHG-320**: Every policy pattern shall carry an optional `mode` field
    with values `block` (default) and `report`; any other value shall be
    rejected at build time. A `report` hit shall render a non-fatal notice to
    stderr and the controlling tty, append `report rule: <id>` to the audit
    sink, and continue to the real shell without changing the exit status.
    Every pattern shall have a policy-matrix case whose `expect` matches its
    mode (`blocked` for `block`, `reported` for `report`). A `report` hit does
    not block, so a matrix case with `expect: allowed` remains satisfied when
    it hits only a `report` rule; `allowed` means no `block`-mode rule matches. The report rules
    for the service-killing class (`report-port-kill`,
    `report-orphan-remove`, `report-network-remove`,
    `report-mass-container-rm`, `report-cross-unit-control`,
    `report-compose-run`) shall be `scope: both` so they also observe
    untrusted script bodies, and shall be ordered after the block rules so a
    command already covered by a block rule reports the block rule first.
    Promotion of a report rule to `block` is a follow-up decision.

---

## 5. Environment Sanitisation (REQ-SHG-400 series)

- **REQ-SHG-400**: Before `execve()`, the guard shall preserve the caller
  environment and PATH by default. It shall remove only variables listed in
  the shell-guard removal policy, with each removal justified by a named
  shell-injection, dynamic-loader, or guard-provenance threat. New variables
  shall not be dropped merely because they are absent from a fixed allowlist.

- **REQ-SHG-401**: The following shall be dropped unconditionally:
  `BASH_ENV`, `ENV` (non-interactive rc injection), `SHELLOPTS`,
  `BASHOPTS`, `PROMPT_COMMAND`, `PS4` (xtrace `$( )` injection),
  `IFS`, `CDPATH`, `GLOBIGNORE`, `FIGNORE`, `HOSTFILE`, all
  `BASH_FUNC_*%%`/`BASH_FUNC_*()` exported-function variables
  (Shellshock class), and the full dynamic-linker/glibc unsecvars
  list (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `LD_DEBUG`,
  `GCONV_PATH`, `GETCONF_DIR`, `NLSPATH`, `GLIBC_TUNABLES`, etc.) as
  enumerated in SPEC-SHELL-GUARD §8.

- **REQ-SHG-402**: The caller's `PATH` shall be preserved before `execve()`.
  Guard-owned executables shall use absolute verified paths; PATH resetting is
  not a substitute for absolute executable selection.

- **REQ-SHG-403**: The binary shall use `secure_getenv()` when
  reading its own environment, so a crafted env var cannot influence
  guard logic in the capability context.

- **REQ-SHG-404**: The guard shall set `RLIMIT_CORE` to 0 (no core
  dumps) and `RLIMIT_NOFILE` to a bounded value before `execve()`.

---

## 6. Audit Logging, Exit Codes, Error Output (REQ-SHG-500 series)

- **REQ-SHG-500**: Every blocked invocation shall be appended only to the
  verified root-owned `/var/lib/workspace-guard/audit/shell-<real-uid>.log`; no audit
  log or mirror may exist under a user-writable directory. The sink shall not
  live under `/var/log`, which is `root:syslog 0775` on Debian/Ubuntu and
  therefore group-writable. Directory/file
  ownership, mode, no-follow opening, locking, syncing, and surfaced-failure
  requirements match REQ-GGUARD-090. Records use the canonical versioned byte
  encoding and boundary-preserving argv fields from REQ-GGUARD-091.

- **REQ-SHG-501**: Audit argv shall never be space-joined, truncated, redacted,
  masked, hashed, or omitted. Assignment values and all other input remain
  forensic evidence under the reversible canonical percent encoding; control and
  non-UTF-8 bytes preserve exact argument boundaries.

- **REQ-SHG-502**: If the log file cannot be opened, the block shall
  still be enforced: logging failure shall never bypass blocking. Every failure
  shall use REQ-GGUARD-092's typed, non-recursive stderr/distinct-tty diagnostic;
  no user-writable or unverified substitute is allowed. The log file shall be
  opened under the verified directory fd with no-follow append semantics.

- **REQ-SHG-503**: The log file shall be opened and written only
  after a block decision is made, never on the pass-through path.

- **REQ-SHG-504**: Exit codes shall be: **0** pass-through (real
  shell exit code via exec), **1** policy block, **2** validation
  error (null bytes, oversize input, malformed argv), **3** not
  privileged or real shell unverifiable.

- **REQ-SHG-505**: The binary shall produce NO output for allowed
  invocations: all output comes from the real shell. Warnings
  (unreadable script source, REQ-SHG-202) go to stderr only.

---

## 7. Deployment and Installation (REQ-SHG-600 series)

- **REQ-SHG-600**: Installation shall be via `sudo make deploy-guard`
  only, root-only. It runs `scripts/install-shell-guard` from the sealed
  release tree (REQ-SHG-610), never from the working tree. It shall be wired
  into the canonical operator flow (`scripts/guard-operator.sh`):
  `make guard-up` shall deploy when the git or shell guard needs install
  (both guards in one bring-up), `make guard-down` shall remove the shell
  guard (before the git guard), `make guard-refresh` shall redeploy,
  and `make guard-check` shall include its health. `make uninstall-shell-guard`
  shall fully reverse the install. `make install-shell-guard` shall hard-fail
  and name `deploy-guard`.

- **REQ-SHG-610**: `make deploy-guard [REV=<commit>] [INSTALL_LOCK=true]`
  (`scripts/deploy-guard`) shall deploy every guard component (shell guard,
  git guard and exempt registry, `workspace-yaml-edit`, and the binary lock
  when it is already installed or `INSTALL_LOCK=true`) from one reviewed
  revision:
  - the checkout shall be on `main`, with HEAD equal to `origin/main` and no
    tracked changes; the staged orchestrator shall match the HEAD blob;
  - REV is `origin/main` unless REV= names a committed ancestor of it
    (rollback);
  - the agent git identity shall be resolved before anything is created: the
    checkout's `config/agent-git-identity`, else the installed
    `/usr/lib/workspace-guard/agent-git-identity`. With neither, the run
    shall stop with the command that creates it. It shall never install the
    `.example` identity;
  - root clones REV into a root-owned candidate and runs its
    `install-git-guard check-host` (`setcap`/`getcap` present, host-provision
    gate, installed class) before the build, so a host the installers would
    refuse is refused with nothing built or installed. The install shall not
    depend on the machine's hostname;
  - the checkout owner runs `make test`, `make test-shell` and the release
    builds with the sealed CI toolchain; root then verifies ownership and
    modes, and seals the tree;
  - gitignored host-local config (`agent-git-identity`, `host-provision.yaml`,
    `home-lock-users.yaml`) is copied in as regular files only;
  - `scripts/guard-preflight` shall refuse a release whose
    `res/provided-host-paths.txt` drops a `/usr/lib/workspace-guard/` path
    that the deployed WORKSPACE-CI references and that exists on the host.
    `GUARD_PREFLIGHT_OVERRIDE="<reason, 20+ chars>"` installs anyway, only
    after the override is appended to the audit sink. A host with no
    deployed CI passes with a notice;
  - the tree is published to `/var/lib/workspace-guard/deploy/current`, the
    installers run from there, `/usr/lib/workspace-guard/deployed-release`
    records `rev`, `tree` and `shell_guard_sha256`, and a deploy line is
    appended to `/var/lib/workspace-guard/audit/shell-0.log`;
  - the shell guard installer runs inside the git guard swap, so a failure in
    either one restores both guards (REQ-GGUARD-243). The previous published
    tree is kept until both verify. On failure it is put back and the candidate
    removed.
  `shell-guard-check` shall compare `/usr/bin/bash` against
  `shell_guard_sha256` when the record exists.

- **REQ-SHG-601**: Install shall relocate the real shell: copy the
  resolved bash path to `/usr/lib/workspace-guard/sealed/bash`, create the
  sealed root as root-owned mode 0700, `chown root:root`, `chmod 0700`,
  verify the copy is a valid ELF, and seal it with `chattr +i`. On
  reconcile, an already-immutable sealed shell proves ownership and mode;
  the chown/chmod step is skipped (it would fail EPERM). The guard binary is
  installed at the resolved bash path with `cap_dac_override=ep`.

- **REQ-SHG-602**: Install shall register a `dpkg-divert` for
  `/bin/bash` (and `/bin/sh` when covered) redirecting to
  `<path>.distrib`, plus an apt post-invoke hook that warns (never
  auto-reinstalls) when the `bash`/`dash` packages change.

- **REQ-SHG-603**: Install shall be idempotent and reconciling:
  re-running fixes stale guard hash, wrong caps, missing divert,
  missing immutable flag, or relaxed `.real` mode.

- **REQ-SHG-604**: On any failure or signal, install shall put back
  exactly the files that were live before, with the same inode and
  capabilities, and print a clear error. It shall never replace a guard
  with stock bash; only the uninstaller restores stock bash. A failed
  first install shall keep the original shell and say that the shell is
  unguarded. The sealed originals shall be locked before any live file
  changes, so exit 3 leaves the host untouched. A host shall never be
  left without a working `/bin/bash`.

- **REQ-SHG-605**: Post-install verification is split between the
  installer and the real-Linux guest e2e. The installer shall confirm:
  correct modes/owners/caps, divert registered, apt hook present,
  guard hash matches the release build, and benign root and non-root `-c`
  invocations exit 0. The QEMU guest
  guest e2e shall additionally
  confirm: `bash -c 'pkill x'` blocked with exit 1 as non-root;
  `bash -c 'ls | tail'` and `bash -c 'ls 2>/dev/null'` blocked with
  exit 1 as both non-root and root; a trusted-tier
  fixture script (root-owned, mode 0755, under a root-owned
  directory) containing `2>/dev/null` executes without body scanning;
  `bash --version`
  works; interactive/login `bash -l` works.

- **REQ-SHG-606**: Because `/bin/sh` and `/bin/bash` are on the
  critical path of every boot script and cron job, install shall probe
  the guard as root before and after the swap: a benign `-c` exits 0,
  `--version` exits 0, and a destructive `-c` exits 1 with the guard's
  own `BLOCKED` message. The exit code alone is no proof, because the
  probed command also exits 1 by itself. The probed command shall be
  harmless if it runs. Before the swap the staged files shall be probed
  at their live paths inside a private mount namespace. A failed probe
  shall stop the install (REQ-SHG-604). The guest e2e shall additionally prove a dpkg-style root-owned
  script exercising `2>/dev/null` keeps working via the trusted
  tier, so package operations keep functioning.

---

## 8. Security Hardening and Performance (REQ-SHG-700 series)

- **REQ-SHG-700**: The binary shall be compiled with
  `panic = "abort"`, release overflow checks, static PIE, full RELRO,
  non-executable stack, stack protection, and `strip`; the exact built and
  installed ELF shall pass REQ-GGUARD-120-equivalent property/digest
  verification before privilege labeling. Binary
  size target: under 500KB stripped. Guard logic on the pass-through
  path shall complete in under 5ms.

- **REQ-SHG-701**: Dependencies shall be limited to `std`, `libc`,
  `nix` (safe wrappers), `rustix` (safe `memfd_create` with
  `MFD_EXEC`, which nix 0.29 does not expose), and the `regex`
  crate (already a workspace dependency; used with
  `regex::bytes::Regex` for byte-exact matching). No `clap`.
  `shell_guard.rs` shall contain no `unsafe` blocks: shared immutable-flag reads
  use REQ-GGUARD-121's centralized reviewed wrapper, `geteuid` uses `nix`, and `AT_SECURE`
  from `/proc/self/auxv`, metadata via `std::fs::symlink_metadata`,
  memfd via `rustix`.

- **REQ-SHG-702**: The guard shall NOT spawn any subprocess for
  parsing or decision logic. The only process transition is the final
  `execve()`.

- **REQ-SHG-703**: Non-UTF-8 bytes in the command string shall not
  cause a pass-through bypass: patterns are matched against raw
  bytes (`regex::bytes::Regex`), never against a UTF-8-validated
  string.

---

## 9. Testing (REQ-SHG-800 series)

- **REQ-SHG-800**: A bats suite `tests/shell/21-shell-guard.bats`
  shall cover: `--help`/usage errors, null-byte rejection, oversize
  rejection, each unconditional block family (REQ-SHG-300), the
  `kill` matrix (allowed and blocked forms), `dd of=` device-prefix
  detection, prefixed forms (`sudo pkill`, `env pkill`), path-qualified
  names (`/sbin/shutdown`), command substitution (`$(pkill x)`: the
  literal text matches), the blocked-shells set (REQ-SHG-307)
  including path-qualified (`/usr/bin/zsh`) and prefix-wrapped
  (`env fish`, `busybox sh`) forms, the suppression families
  (REQ-SHG-308 pipe sinks incl. `| tail -n N` and `2>&1 | tail`,
  REQ-SHG-309 redirect targets incl. `2> /dev/null`, `&> /dev/null`,
  `>/dev/null 2>&1`; REQ-SHG-310 `|| true` / `| true` / `|| :` with
  allowed bare-`true` controls), the documented false positive
  (`echo "use | tail"` blocks), trusted-tier exemption-with-audit
  for root-owned scripts, the script-swap TOCTOU fixture (blocked
  idiom introduced between write and exec is still blocked via the
  sealed memfd), and pass-through of benign commands.

- **REQ-SHG-801**: The build-time policy matrix
  (`config/shell_guard_policy_matrix.yaml`) shall assert every case in the
  matrix agrees with the compiled policy; a disagreement fails the
  build.

- **REQ-SHG-802**: Rust unit tests shall cover the pattern table as
  pure functions (input bytes → first matching rule, if any)
  including adversarial inputs: patterns inside quotes (match:
  documented false positive), non-UTF-8 bytes, pipe-sink patterns
  with options (`| tail -n 5`), spaced redirections (`2> /dev/null`),
  quoted targets (`2>"/dev/null"`: matches, quotes are not
  stripped), and connector-less controls (`tail file`, `true` after
  `;`) that must NOT match.

- **REQ-SHG-803**: Environment tests shall assert that caller PATH and
  ordinary caller variables survive into the child, while `BASH_ENV`,
  exported functions, and dynamic-loader variables explicitly listed by the
  removal policy do not survive.

- **REQ-SHG-804**: Config consistency tests in
  `git-guard/src/config_consistency_tests.rs` shall verify
  `config/shell_guard_policy.yaml` parses, every pattern compiles as
  a valid bytes-regex, every entry carries a non-empty hint, and
  every matrix case references a known rule id. Unit tests in
  `src/shell_guard/tests.rs` shall verify that every command and script
  rule hint carries the `Instead:` label, so each block report names a next
  step. `scope: file` rules appear only in scanner findings and are exempt.

- **REQ-SHG-805**: An authoritative end-to-end suite shall run inside a
  bare real-Linux guest as real root and cover: the full runtime block matrix
  through a capability-context guard, the install lifecycle
  (NOT INSTALLED -> install -> OK, idempotent reconcile), live-fire
  blocks through the installed `/bin/bash` as root and as a
  non-root user (with per-user audit), survivability (dpkg divert,
  apt hook, login shells), drift repair (missing hook, stale
  binary), the fail-closed property (stripping the guard's file
  capability makes every new non-root shell exit 3), and uninstall
  with byte-identical stock restore.
  Rootless container runtimes cannot establish AT_SECURE (file
  capabilities are stored as `user.overlay` xattrs the kernel
  ignores), so the capability-context battery is authoritative in
  the QEMU guest only.

  Recovery from the fail-closed state is root running
  `sudo make deploy-guard` from a reviewed release. Root is unconfined
  break-glass (REQ-EXEC-104) and is exempt from the AT_SECURE gate, so no
  working-tree install exists or is permitted. See AUDIT-HARDENING-2026-11
  HG-16.

- **REQ-SHG-807**: The diverted package copy at `<resolved-bash>.distrib`
  shall be root-owned with mode `0700`. It is recovery state only and shall
  never be used by tests, hooks, or user-facing tooling as an executable shell.
  `shell-guard-check` shall report drift when this mode or ownership is wrong.

- **REQ-SHG-808**: Tests shall verify that the sealed path constants match the
  documented fixed paths `/usr/lib/workspace-guard/sealed/bash` and
  `/usr/lib/workspace-guard/inline-scan`, and that normative
  documentation names no obsolete real-shell path. Documentation and constants
  are checked locally; there is no cross-repository runtime contract.

---

## 10. Exclusive Posture and Rule Disposition (REQ-SHG-900 series)

- **REQ-SHG-900**: Every rule id in `config/shell_guard_policy.yaml`
  shall have exactly one disposition in
  [SPEC-EXEC-POLICY §7](../specifications/SPEC-EXEC-POLICY.md#7-rule-disposition-matrix):
  `exec`, `fs`, `effect`, `kcode`, `caps`, `content`, `hybrid`, or
  `session`. A rule without a disposition fails the REQ-EXEC-151 gate.

- **REQ-SHG-901**: A rule owned by a kernel lane shall be removed from the
  policy file only after the owning lane is proven to deny the effect for
  path, renamed-copy, and syscall forms, and an audit record is produced
  (REQ-EXEC-152).

- **REQ-SHG-902**: Rules dispositioned `content` (the output
  suppression family (REQ-SHG-308/309/310), the inline-code contract
  (`inline-shell`, `uv-inline-interp`, `inline-code-channel`)) shall
  remain in the guard. They have no kernel-observable effect, or depend
  on the `execve` argument vector the kernel LSM cannot reliably read.
  Argument-vector enforcement is a later phase rather than this one.

- **REQ-SHG-903**: Environment sanitisation (§5), the `AT_SECURE`
  capability gate (§2), and untrusted-script memfd staging (§4.1) are
  `session` behavior; they remain in the guard and are not a kernel lane
  owner.

- **REQ-SHG-904**: While a kernel-owned rule is still present, it remains
  enabled as defense in depth. The two layers shall not conflict: the
  kernel lane deny is authoritative, and the textual block provides the
  explanatory report.

---

## 11. Non-Goals

- **REQ-SHG-NG-01**: The shell guard SHALL remain a text-policy wrapper.
  Sandboxing of filesystem access, network, and resource consumption is
  specified in [REQ-SANDBOX](REQ-SANDBOX.md); the always-on execution posture
  is [REQ-EXEC-POLICY](REQ-EXEC-POLICY.md).

- **REQ-SHG-NG-02**: Destruction performed through interpreters
  (`python3 -c 'os.kill(...)'`, `perl -e ...`) SHALL be closed by the
  exclusive execution posture (the exec lane denies non-allowlisted
  interpreter hashes) and
  the effects lane of REQ-EXEC-130-136; until that authority is attached,
  it remains bounded by the binary lock and auditd layers.

- **REQ-SHG-NG-03**: The guarded pair SHALL be exactly bash and
  sh-resolving-to-bash. Invocation of any other shell from within a guarded
  shell SHALL be blocked (REQ-SHG-307). A shell binary renamed or
  copied to an unlisted name (e.g. a user-compiled zsh at
  `~/bin/mysh`) defeats basename matching; this residual is closed by
  the content-hash allowlist of REQ-EXEC-111 rather than by the text scan.

- **REQ-SHG-NG-04**: The guard SHALL block or allow without prompting.
  Interactive approval flows belong to the agent's permission layer.

- **REQ-SHG-NG-05**: The guard SHALL use raw-text pattern matching without a
  shell parser. Anything the patterns do not match passes to the real shell
  (REQ-SHG-304), and the evasion classes of REQ-SHG-208 are accepted
  residuals.

- **REQ-SHG-NG-06**: Agent-side config (opencode `permission` rules,
  plugins) SHALL remain outside this binary's scope: it is a complementary,
  user-space layer that this binary neither depends on nor manages.

- **REQ-SHG-NG-07**: Suppression performed INSIDE an interpreter
  (`python3 -c 'subprocess.run(..., stdout=subprocess.DEVNULL)'`,
  redirecting to a log file that is never read) SHALL remain outside
  shell-layer text detection, per the same interpreter-indirection boundary as
  REQ-SHG-NG-02. Suppression spelled with shell grammar (pipes to
  `tail`/`head`, `/dev/null` redirects, `|| true`) IS in scope
  (REQ-SHG-308/309/310).

---

## 12. Reusable Inline Detection Engine (REQ-SHG-1000 series)

- **REQ-SHG-1000**: The guard shall provide one Rust inline-detection engine,
  used in-process by the shell guard and by a scanner entrypoint built from
  the same binary.

- **REQ-SHG-1001**: The scanner entrypoint shall be installed as a separate
  copy of the guard binary at `/usr/lib/workspace-guard/inline-scan`, owner
  root:root, mode 0755. It shall carry no file capabilities and shall not
  share an inode with the guard. It shall live outside the sealed guard root,
  which stays root:root mode 0700. The entrypoint shall dispatch only when
  `argv[0]` names `inline-scan` and `/proc/self/exe` is that path. Before
  reading any request path, a non-root scanner shall clear all capability
  sets and exit 2 if any capability remains. The scanner therefore reads only
  what its caller can read (HG-13). The entrypoint shall not alter shell
  invocation behaviour. `shell-guard-check` shall report drift when the
  scanner carries file capabilities, shares the guard inode, or still exists
  inside the sealed guard root.

- **REQ-SHG-1002**: The canonical inline policy shall be root-owned guard
  configuration compiled into the guard at build time. It shall declare
  rules, allowed constructs, decode depth, contexts (`file`, `command`,
  `script`), mask behaviour, exemptible state, reason, and hint.

- **REQ-SHG-1003**: The shell guard shall evaluate command text and untrusted
  script bodies through the one shared inline engine.

- **REQ-SHG-1004**: The scanner shall accept one JSON batch of `path` and
  `language` entries and return JSON findings with rule identity, category,
  line, column, view, matched text, reason, hint, and block state. Input
  shall be strict UTF-8. Invalid UTF-8 or NUL bytes in a selected file shall
  fail the request.

- **REQ-SHG-1005**: The policy shall declare a structural substitution rule
  that blocks textual reconstruction of an interpreter inline token. The rule
  shall evaluate the original text and shall be non-exemptible.

- **REQ-SHG-1006**: WORKSPACE-CI shall consume the one scanner. An absent,
  unreadable, incompatible, or failed scanner shall fail the CI check.

- **REQ-SHG-1007**: The guard is a dependency of WORKSPACE-CI. The scanner
  shall be installed before the CI artifact that consumes it, and the CI
  deployment preflight shall verify it.

- **REQ-SHG-1008**: Inline policy changes are guard changes. They require a
  guard rebuild and installation and are not applied by a CI-only change.

- **REQ-SHG-1009**: Time or memory limits shall not change a detection result.
  The scanner shall process the batch to completion or fail with a specific
  diagnostic.

- **REQ-SHG-1010**: Shared conformance vectors shall prove that the shell
  guard and the CI consumer return identical findings for the same text,
  language, and context.
