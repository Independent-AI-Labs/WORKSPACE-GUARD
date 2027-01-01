# Specification: Shell Guard (bash/sh Command Wrapper)

**Date:** 2026-07-27
**Status:** IMPLEMENTED (bats 21-shell-guard green; QEMU guest e2e 85 checks green)
**Type:** Specification
**Requirements:** [REQ-SHELL-GUARD](../requirements/REQ-SHELL-GUARD.md)
**Related:** [SPEC-GIT-GUARD](SPEC-GIT-GUARD.md), [SPEC-BINARY-LOCK](SPEC-BINARY-LOCK.md), [SPEC-AUDIT](SPEC-AUDIT.md)

---

## 1. Architecture Overview

```
Agent / user invokes: bash -c '<command string>'     (or: bash script.sh, sh -c ...)
                              │
                              ▼
              /bin/bash  (workspace-shell-guard, root:root 0755,
                          cap_dac_override=ep)
                              │
        ┌─────────────────────┼──────────────────────────┐
        │                     │                          │
        ▼                     ▼                          ▼
  Classify argv         Scan raw text against      Sanitise env
  (-c / script /        the compiled regex         (allow-list,
   interactive)          pattern table (command     PATH reset,
                         string or script file      drop BASH_ENV,
                         content, as bytes)         LD_*, funcs)
        │                     │                          │
        └─────────────────────┼──────────────────────────┘
                              │
                         Any pattern matches?
                             ┌──┴──┐
                           YES     NO
                            │       │
                            ▼       ▼
                     Block + log  execve("/usr/lib/workspace-guard/sealed/bash",
                     (exit 1)     original argv, clean envp)
                     all tiers    real shell: root:root 0700, +i
```

The guard is a **thin capability-enabled wrapper**. Its sole purpose
is to:

1. Acquire the text to scan (the `-c` command string or the script
   file content).
2. Match the raw text, as bytes, against the compiled regex deny
   policy. There is no tokenizer and no parsing.
3. Sanitise the execution environment.
4. If safe, `execve()` the verified real shell with the original
   argv.
5. If unsafe, block with an audit log entry (exit 1).

It does NOT re-implement the shell. It does NOT sandbox allowed
commands. It does NOT read any config file at runtime: policy is
compiled in from `config/shell_guard_policy.yaml` via `build.rs`.

### Key Design Principle

> **Allowlist in kernel, deny-list in text.** The **kernel** owns the
> execution authority: [SPEC-EXEC-POLICY](SPEC-EXEC-POLICY.md) allows
> only reviewed executables by path and content hash. This guard is the
> **content-policy layer**: the shell's legitimate surface is unbounded,
> so the guard blocks the enumerable behavior set (inline code, output
> suppression) and the catastrophic idioms that approximate an effect,
> and passes everything else through. Patterns live in root-owned YAML;
> adding a rule never requires a Rust change.

Every rule in `config/shell_guard_policy.yaml` carries a **disposition**
(§18): `kernel-authoritative` rules are enforced by the kernel authority and
are retired once proven; `content-policy` rules stay here. The guard is not
the authority; a non-bash parent was always able to `execve` directly
(AUDIT-RESIDUAL-COVERAGE D-04).

The guard covers `bash` and `sh`; where `/bin/sh` does not resolve to bash,
the real target (`dash`) must be covered or `/bin/sh` repointed to the guarded
pair (REQ-SHG-007).

---

## 2. Threat Model

The threat, in order of severity:

1. A non-root AI agent (uid 1000, no capabilities) receives a shell
   tool whose implementation runs `<shell> -c <command>` as a
   non-interactive, non-login process. The agent emits a
   command string containing `pkill -f opencode`, `kill -9 -1`,
   `shutdown now`, `systemctl poweroff`, `mkfs.ext4 /dev/sda1`,
   `dd if=/dev/zero of=/dev/sda`, `wipefs -a /dev/sda`,
   `chattr -i /usr/bin/git.original`, or `umount` of a guard
   mountpoint.
2. The command executes with the agent's full user privileges,
   killing the supervisor, severing the session, or destroying
   guard-protected state that other layers (binary lock, home lock)
   depend on.
3. Agent-side mitigations (`permission.bash` deny patterns,
   `tool.execute.before` plugin hooks) live in user-writable config
   (`opencode.json`, `.opencode/plugins/`), so the same agent can
   edit them away. They are a complementary layer rather than a control.

**Mitigation**: `/bin/bash` is a compiled root-owned guard. The real
shell at `/usr/lib/workspace-guard/sealed/bash` is mode 0700 root:root: a
non-root agent
cannot read or execute it directly, cannot `LD_PRELOAD` around the
guard (§8), and cannot learn a bypass by reading guard source. The
guard pattern-scans the command string before any exec and blocks
the catastrophic set unconditionally. Automation does not invoke the backing
interpreter directly.

---

## 3. Privileged Execution

### 3.1 Capability Model (not SUID)

The guard is installed with file capability `cap_dac_override=ep`,
mode 0755 root:root. It must NOT be SUID-root: on `execve()` of the
non-SUID real shell, a SUID-root guard would preserve euid 0 and
hand every caller a root shell. With file capabilities:

- euid stays the invoking user throughout.
- `cap_dac_override` lets the guard `execve()` the 0700-root real
  shell and read script files for scanning.
- On `execve()` of the real shell (which has no file caps), the
  kernel clears the permitted/effective sets automatically. No
  `setuid()`/`setgid()`/`prctl()` calls are needed or permitted.

### 3.2 Privileged Execution Detection

The guard detects its capability context by parsing
`/proc/self/auxv` for the `AT_SECURE` entry in safe Rust (no
`unsafe`; the git guard uses `libc::getauxval`, SPEC-GIT-GUARD
§2.2). If `AT_SECURE == 0`, the guard refuses to operate (exit 3):
an attacker-compiled copy of the guard without the file capability
cannot read the sealed shell and fails closed.

### 3.3 Real Shell Verification

Before `execve()`, the guard verifies the sealed real shell at
`/usr/lib/workspace-guard/sealed/bash`:

1. `lstat()`: must exist and be a regular file (`S_IFREG`) rather than a
   symlink.
2. Owner UID must be 0.
3. Mode bits must be exactly `0700`.

Any failure: exit 3. This prevents replacement of the real shell
with a malicious binary or a permission relaxation.

---

## 4. Invocation Forms and Argument Parsing

The guard classifies argv (after its own argv[0]) into three forms:

| Form              | Shape                                          | Handling                                                                                                    |
| ----------------- | ---------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| Command string    | `bash -c STR [name [args...]]`, `bash -xc STR` | Scan STR against the pattern table (§5); full policy, no exemption                                          |
| Script file       | `bash FILE [args...]`, `bash -- FILE`          | Open `O_NOFOLLOW`, `fstat`, classify trust tier (§4.1), scan content (§5); unreadable → warn + pass through |
| Interactive/login | `bash`, `bash -l`, `bash -i`, argv[0] `-bash`  | Pass through unchanged (typed REPL input is unscanned; the guard wraps process spawn rather than the line editor)  |

### 4.1 Script Trust Tiers (REQ-SHG-211)

Invocation context (`-c` vs script vs TTY vs parent process) is
NEVER a trust signal: the constrained party chooses the invocation
form, so any context-based discrimination is exploitable by
construction (`printf 'cmd | tail\n' > /tmp/x.sh && bash /tmp/x.sh`
would walk around a `-c`-only ban). The only trust boundary is
ownership provenance, which the agent cannot forge.

A script file is **trusted tier** iff, at `open(O_NOFOLLOW)` +
`fstat()` time:

1. it is a regular file owned by UID 0,
2. group and other write are denied, and
3. either every parent directory component up to `/` is root-owned
   and not group/other-writable, or the parent chain is
   **immutable-anchored** (REQ-SHG-214): every component from the
   script up to a boundary directory is root-owned and not
   group/other-writable, and that boundary directory carries
   `FS_IMMUTABLE_FL`, read via the `FS_IOC_GETFLAGS` ioctl (no
   `lsattr` subprocess). Root ownership of a file under an
   agent-owned ancestor is not sufficient on its own: the agent can
   rename the ancestor and recreate the whole subtree
   (unlink+recreate). An immutable boundary directory cannot be
   renamed or replaced by the agent-owned parent above it, so the
   anchored chain is exactly as tamper-proof as the full-root chain.
   `/opt/workspace-ci` instead uses a complete root-owned parent chain and
   immutable artifact. Direct regular files in this tier are executed by path
   without raw-text body scanning. Command strings and untrusted script bodies
   remain policy-scanned.

Trusted tier: direct regular files with this provenance are executed by
path without raw-text body scanning. The root-owned,
immutable-anchored path is what prevents the agent from authoring or
modifying them. Untrusted tier (everything else, including all
agent-writable files and every `-c` string) remains subject to the full
block policy for all users including root.

Parsing rules:

- Short flags may be bundled (`-xc STR`): the bundle containing `c`
  consumes the next argv element as the command string. `c` is only
  special as the LAST flag of its bundle (`-cx` means `-c` with the
  NEXT bundle as string, which bash itself rejects: pass through).
- Long flags: `--help` and `--version` pass through (handled by the
  real shell). Any `--` ends option processing.
- Flags that take separate operands (`--init-file`, `--rcfile`) have
  their operand skipped during classification.
- A leading `-` in argv[0] (`-bash`, `-sh`) marks a login shell; it
  is preserved verbatim into the exec'd argv[0].
- Null bytes anywhere in argv: exit 2.
- Command strings or script content over 1 MiB: exit 2.

The personality is selected from `basename(argv[0])` with a leading `-`
stripped (`src/shell_guard/shells.rs`):

- `bash` execs `/usr/lib/workspace-guard/sealed/bash`.
- `dash` execs `/usr/lib/workspace-guard/sealed/dash`.
- `sh` execs the sealed dash when the installer sealed one (`/bin/sh` is
  dash). Otherwise `/bin/sh` is the guard installed over bash, and `sh` execs
  the sealed bash with argv[0] `sh`, so bash runs in POSIX mode.

---

## 5. Raw-Text Pattern Scanner

There is no tokenizer. The scanner takes the text to check (the
`-c` string or the script content) as raw bytes and runs every
compiled pattern from the policy table over it. The first match
wins. Matching uses `regex::bytes::Regex` so non-UTF-8 input is
scanned byte-exactly (REQ-SHG-205, REQ-SHG-703).

### 5.1 Pattern Semantics

- Patterns are matched unanchored, anywhere in the text.
- Word boundaries (`\b`) delimit command names: `\bpkill\b` matches
  `sudo pkill -f x`, `/usr/bin/pkill x`, and `$(pkill x)`, but not
  `pkillx`.
- Interpreter-name rules (group 13) use a complete-token boundary
  `([^[:word:]-]|$)` instead of `\b`: a hyphen continuation names a
  different tool, so `node-gyp` and `python3-config` do not match
  `node`/`python`.
- **Connector context is spelled in the pattern** (REQ-SHG-206):
  `\|\s*(tail|head)\b` fires only after a pipe; `\|\|\s*(true|:)\b`
  only after `||`. Bare `tail file` and bare `true` after `;` never
  match.
- Quotes and comments are NOT special (REQ-SHG-207): `echo "a | tail"`
  matches the pipe-sink pattern and is blocked. Accepted false positive;
  rewrite automation to avoid ambiguous raw text.
- Quote-splitting evasion (`pki''ll`), variable indirection, and
  dynamic `eval` do NOT match and are documented residuals (§16,
  REQ-SHG-208).

### 5.2 Size and Depth Bounds

- Command strings and script content over 1 MiB: exit 2
  (REQ-SHG-204). No recursion exists, so there is no depth bound;
  regex compilation happens once at startup from the compiled-in
  pattern strings, and matching is linear-time (the `regex` crate
  guarantees no catastrophic backtracking).

---

## 6. Block Decision

Every pattern in the policy table is tried against the raw text; the
first match wins. Patterns carry a `scope` (REQ-SHG-312): `command`
rules only apply to `-c` text, `script` rules only to script bodies,
`untrusted-script` rules only to untrusted script bodies, and `both` (the
default) to every scanned context. Trusted-tier direct regular
files (§4.1) are executed by path without raw-text body scanning;
trust certifies provenance, and the root-owned or immutable-anchored
path is what keeps the agent from authoring or modifying the file.
Command strings and untrusted script bodies remain policy-scanned.

The pattern groups (exact regexes live in
`config/shell_guard_policy.yaml`, §7):

```
1. Destructive commands      \b(pkill|killall|skill|snice|shutdown|
                              reboot|poweroff|halt|kexec|telinit|
                              wipefs|fdisk|sfdisk|cfdisk|parted|
                              mkfs(\.[a-z0-9]+)?)\b        → BLOCK
2. Shell escape              \b(zsh|dash|fish|nu|ksh93?|mksh|tcsh?|
                              ash|yash|rc|elvish|xonsh|pwsh|
                              powershell)\b, \bbusybox\s+(sh|ash)\b
                                                             → BLOCK
3. Power verbs               \b(systemctl|loginctl)\s+[^;|&]*
                              \b(poweroff|reboot|halt|kexec|
                              soft-reboot|suspend|hibernate|
                              hybrid-sleep|kill)\b         → BLOCK
4. kill mass-target forms    \bkill\b[^;|&]*(\s-1(\s|$)|%|
                              \s-[0-9]{2,}(\s|$))          → BLOCK
5. chattr -i                 \bchattr\b[^;|&]*\s-i\b       → BLOCK
6. rm --no-preserve-root     \brm\b[^;|&]*--no-preserve-root → BLOCK
7. dd of= device             \bdd\b[^;|&]*\bof=/dev/(sd|nvme|
                              mmcblk|vd|mapper/|disk/)     → BLOCK
8. mount/umount protected    \b(u?mount)\b[^;|&]*
                              /usr/lib/workspace-guard     → BLOCK
9. swapoff -a                \bswapoff\b[^;|&]*\s-a\b      → BLOCK
10. Suppression pipe sinks   \|\s*(tail|head)\b            → BLOCK
11. Suppression redirects    (&?>|[0-9]+>>?)\s*/dev/null   → BLOCK
12. Suppression null swallows (\|\||\|&?)\s*(true|:)\b     → BLOCK
13. Interpreter escape       \b(python[0-9.]*|perl[0-9.]*|ruby|
                              irb|node|nodejs|deno|bun|php[0-9.]*|
                              lua[0-9.]*|luajit|tclsh|wish|expect|
                              Rscript|raku|julia|awk|gawk|mawk|
                              nawk)([^[:word:]-]|$)          → BLOCK
                               (scope: command and untrusted-script,
                               REQ-SHG-313)
14. ALL CLEAR → sanitise env, execve real shell
```

Group 13 closes the interpreter-escape vector in command text and untrusted
script bodies: an interpreter is an unscanned command channel that voids
groups 1-12. Trusted-tier status does not authorize inline interpreter code.
Technology mixing uses an approved extension-qualified isolated script or a
compiled implementation. Package-manager lifecycle bodies spawned as
`sh -c '<body>'` (e.g. npm's `node-gyp rebuild`) arrive as command text and
are scanned in command scope; hyphenated tool names such as `node-gyp` are
not interpreter invocations and pass.

Group 2 closes the shell-escape vector: the guarded pair cannot be
used as a springboard to an unguarded interpreter. Nested `bash` /
`sh` invocations are NOT blocked: they resolve to the guard's own
paths and re-enter the guard, so policy is re-applied at every
nesting level. Only the `busybox sh`/`busybox ash` shell applets
match; other applets pass (the binary lock covers SUID busybox,
SPEC-BINARY-LOCK).

### 6.1 Block Messages

```
BLOCKED: bash -c '<command>' (<rule>) (<ISO-8601-timestamp>)
  -> Reason: <why the rule exists>
  -> Instead: <next step the caller may take>
  -> Operator only: <root-only route, when one exists>
  -> Offending excerpt:
       <matching text>
  -> Origin: <uid, cwd, and process chain>
```

Written to both stderr and `/dev/tty` (if openable). The labels match
the git guard layout (SPEC-GIT-GUARD §4.1). The text comes from the
policy YAML. Each `hint:` is one line with inline labels:

```text
<why> Instead: <next step> Operator: <root-only route>
```

`report::guidance` splits it at ` Instead: ` and ` Operator: `. The
operator part is optional. A hint without the `Instead:` label is
printed whole as `-> Hint:`. Hints are changed in place with
`yaml-set-item` (SPEC-YAML-EDIT 4.11), which keeps the rule order that
first-match reporting depends on.

Two reports are not rules and have fixed text: `fd-script-source` (a
script delivered by pipe or descriptor) and `script-unreadable` (a path
the guard cannot open). Both omit the excerpt.

### 6.2 kill Argument Matrix

| Invocation                                                  | Decision                |
| ----------------------------------------------------------- | ----------------------- |
| `kill 1234`                                                 | allow                   |
| `kill -9 1234`, `kill -TERM 1234 1235`, `kill -s KILL 1234` | allow                   |
| `kill -l`, `kill -L` (list signals)                         | allow                   |
| `kill %1`, `kill %%`                                        | block (job spec)        |
| `kill -9 -1`, `kill -TERM -1`                               | block (all processes)   |
| `kill -9 -1234` (negative pgrp)                             | block                   |
| `kill -0 1234`                                              | allow (existence probe) |

Rule: the pattern fires on a job spec (`%`), a `-1` target, or a
negative multi-digit PID anywhere in the `kill` operand text; pure
numeric-PID forms never match.

---

## 7. Policy Config Schema

`config/shell_guard_policy.yaml` (with sibling
`shell_guard_policy.schema.yaml`), compiled in by `build.rs`. The
schema is a flat pattern table: every rule is
`{id, regex, hint, scope?}` where `scope` is `command` | `script` |
`untrusted-script` | `both` (default `both`, REQ-SHG-312); the regexes are the group
shapes of §6 written out in full. Rules that serve the shared inline engine
additionally declare `contexts`, `mask`, `exemptible`, `category`, and
`reason`; see §20. Example
excerpt:

```yaml
version: 1

# Every entry: stable rule id (used in block messages, audit logs,
# and the policy matrix), a bytes-regex matched unanchored against
# the raw command text, and a remediation hint.
patterns:
  # --- destructive commands (REQ-SHG-300) ---
  - {
      id: process-by-name,
      regex: '\b(pkill|killall|skill|snice)\b',
      hint: "use kill <pid> on the specific process",
    }
  - {
      id: power-command,
      regex: '\b(shutdown|reboot|poweroff|halt|kexec|telinit)\b',
      hint: "power actions are an operator operation",
    }
  - {
      id: fs-destroy,
      regex: '\b(wipefs|fdisk|sfdisk|cfdisk|parted|mkfs(\.[a-z0-9]+)?)\b',
      hint: "filesystem/partition destruction is blocked",
    }
  # --- shell escape (REQ-SHG-307) ---
  - {
      id: alt-shell,
      regex: '\b(zsh|dash|fish|nu|ksh93?|mksh|csh|tcsh|ash|yash|rc|elvish|xonsh|pwsh|powershell)\b',
      hint: "only bash/sh are permitted on this host",
    }
  - {
      id: busybox-shell,
      regex: '\bbusybox\s+(sh|ash)\b',
      hint: "only bash/sh are permitted on this host",
    }
  # --- power verbs / kill / flags / dd / mounts / swap (REQ-SHG-300..302) ---
  - {
      id: power-verb,
      regex: '\b(systemctl|loginctl)\s+[^;|&]*\b(poweroff|reboot|halt|kexec|soft-reboot|suspend|hibernate|hybrid-sleep|kill)\b',
      hint: "power actions are an operator operation",
    }
  - {
      id: kill-mass,
      regex: '\bkill\b[^;|&]*(\s-1(\s|$)|%|\s-[0-9]{2,}(\s|$))',
      hint: "use kill <pid> on the specific process",
    }
  - {
      id: chattr-strip,
      regex: '\bchattr\b[^;|&]*\s-i\b',
      hint: "immutability strip is blocked",
    }
  - {
      id: rm-rootfs,
      regex: '\brm\b[^;|&]*--no-preserve-root',
      hint: "root-fs deletion is blocked",
    }
  - {
      id: dd-device,
      regex: '\bdd\b[^;|&]*\bof=/dev/(sd|nvme|mmcblk|vd|mapper/|disk/)',
      hint: "writing block devices is blocked",
    }
  - {
      id: mount-protected,
      regex: '\b(u?mount)\b[^;|&]*/usr/lib/workspace-guard',
      hint: "guard mountpoints are protected",
    }
  - {
      id: swap-teardown,
      regex: '\bswapoff\b[^;|&]*\s-a\b',
      hint: "swap teardown is blocked",
    }
  # --- output suppression (REQ-SHG-308/309/310) ---
  - {
      id: suppress-pipe,
      regex: '\|\s*(tail|head)\b',
      hint: "run without truncation; write long output to a file and read it with offset/limit",
    }
  - {
      id: suppress-null,
      regex: '(&?>|[0-9]+>>?)\s*/dev/null',
      hint: "capture output and print it on failure instead of discarding it",
    }
  - {
      id: suppress-swallow,
      regex: '(\|\||\|&?)\s*(true|:)\b',
      hint: "handle the exit code explicitly instead of masking it",
    }
  # --- interpreter escape (REQ-SHG-313; -c text, command position) ---
  - {
      id: alt-interp,
      regex: '(^|([\n;|&`]|&&|\|\||\$\()\s*|\b(sudo|doas|env|exec|nice|nohup|setsid|stdbuf|timeout|xargs)\b(\s+(-[^;|&\s]*|[A-Za-z_]+=\S*))*\s+)(python[0-9.]*|perl[0-9.]*|...|awk|gawk|mawk|nawk)\b',
      hint: "interpreters are an unscanned command channel; run them from a script or the operator shell",
      scope: command,
    }
  # --- path-qualified / stdin inline code (REQ-SHG-313/314) ---
  - {
      id: interp-inline-code,
      regex: '... (python|perl|node|bash|sh|awk|...) followed by -c, -e, stdin -, <, or << ...',
      hint: "inline interpreter code is blocked even via a path-qualified interpreter; run a committed script file instead",
      scope: both,
    }
```

The alt-interp match is command-position only: an interpreter name
blocks at the start of the `-c` text or directly after a command
separator or launcher word (`sudo`, `env`, `exec`, `timeout`,
`xargs`, ...). Intermediate path components (`.venv/lib/python3.11/...`),
arguments of other commands (`command -v python3`), and
`uv run python path/to/script.py` is permitted only as an approved isolated
script invocation. `uv run python -c`, `uv run python -`, heredoc/stdin
payloads, and equivalent inline forms are blocked. `uv` is the sanctioned
launcher rather than an inline-code exemption. Interpreter rules apply in command
text and untrusted script bodies; trusted-tier status does not authorize
inline code.

Path-qualified interpreter executables (`/opt/venv/python`,
`/opt/venv/python3`) are invocations rather than intermediate path components.
The `interp-inline-code` rule (`scope: both`) blocks such an executable,
and a bare interpreter that escaped `alt-interp` via leading
`VAR=value` assignments, when it carries `-c`, `-e`, `--eval`/`--execute`/
`--expr`/`--code`, stdin `-`, a `<` redirect, or a heredoc with a quoted or
unquoted delimiter. It also covers shell stdin/heredoc delivery
(`bash <<'EOF'`). A path-qualified interpreter running a script file
(`/opt/venv/python path/to/script.py`) and `-m module` remain allowed.

Inline code is prohibited across guarded contexts: interpreter `-c`/`-e`/stdin,
heredoc program text, nested `bash -c`/`sh -c`, `eval`, dynamic `source`, and
code-bearing command/process substitutions. Technology mixing uses a reviewed
extension-qualified script file and its sanctioned launcher.

Adding a rule is a YAML edit (via the secure editor) plus rebuild;
the Rust code never changes. `build.rs` validates that every pattern
compiles as a bytes-regex, every id is unique, and every matrix case
references a known id.

`config/shell_guard_policy_matrix.yaml` holds the case matrix
(`input` → `blocked`|`allowed`, with expected rule and an optional
`ctx: command|script` selecting the scan context, default
`command`) validated at build time against the compiled policy,
mirroring the git guard's `git_guard_policy_matrix.yaml` mechanism
(`build.rs` `validate_policy_matrix`).

---

## 8. Environment Sanitisation

### 8.1 Unset List

**Shell injection vectors** (dropped unconditionally):

```
BASH_ENV / ENV       → non-interactive rc file sourcing
SHELLOPTS / BASHOPTS → option injection into every child shell
PROMPT_COMMAND       → command run before every prompt
PS4                  → xtrace prefix, subject to $( ) expansion
IFS / CDPATH / GLOBIGNORE / FIGNORE / HOSTFILE → word-splitting and glob tricks
BASH_FUNC_*%% / BASH_FUNC_*() → exported functions (Shellshock class)
```

**Dynamic linker / glibc unsecvars** (defense-in-depth): the same
list as SPEC-GIT-GUARD §5.1 (`LD_PRELOAD`, `LD_LIBRARY_PATH`,
`LD_AUDIT`, `LD_DEBUG`, `LD_BIND_NOW`, `LD_PROFILE`, `GCONV_PATH`,
`GETCONF_DIR`, `NLSPATH`, `RES_OPTIONS`, `HOSTALIASES`, `LOCPATH`,
`MALLOC_TRACE`, `GLIBC_TUNABLES`, ...).

### 8.2 PATH Reset

PATH is set to `/usr/local/bin:/usr/bin:/bin`.

### 8.3 Preserved Variables

```
HOME USER LOGNAME LANG LC_* TERM COLORTERM
DISPLAY WAYLAND_DISPLAY SSH_AUTH_SOCK GPG_TTY
PWD OLDPWD SHLVL SHELL TZ XDG_*
TMPDIR        → only if absolute and user-writable, else dropped
OPENCODE_*    → agent detection markers; inert for the guard
WORKSPACE_*   → workspace tooling contract vars
AMI_*         → workspace shell-environment contract vars
                (AMI_QUIET_MODE et al.; stripping them re-triggers
                per-command banner/toolchain probes)
```

### 8.4 Implementation

Allow-list construction from scratch (same rationale as
SPEC-GIT-GUARD §5.4): a deny-list of env vars is inherently
incomplete; the allow-list has a closed surface. The guard reads its
own environment via `secure_getenv()` only. Before `execve()` it
sets `RLIMIT_CORE` to 0 and clamps `RLIMIT_NOFILE` - soft and hard
alike - to the compiled policy constant `NOFILE_LIMIT`, emitted into
`shell_guard_config.rs` at build time from
`config/git_guard_resource_limits.yaml` (currently 65536; raised
256 -> 4096 -> 65536 as legitimate hook and build chains hit EMFILE,
the last on 2026-09-14). Both limits are set to the clamped value so
the child's ceiling does not depend on the launch path's inherited
soft limit (cap-only `min()` semantics left PAM-launched shells at
soft=1024 - corrected 2026-09-14).

---

## 9. Real Shell Exec

```rust
// argv is the ORIGINAL argv (with argv[0] possibly "-bash"/"sh"),
// path is the verified real shell. execve does not return on success.
match nix::unistd::execve(real_path, &argv_c, &envp) {
    Ok(inf) => match inf {},
    Err(errno) => {
        eprintln!("FATAL: execve failed: {}",
                  std::io::Error::from_raw_os_error(errno as i32));
        std::process::exit(3);
    }
}
```

- `real_path` is chosen per personality (§4): sealed bash for `bash`,
  sealed dash for `dash`, and for `sh` the sealed dash when present,
  otherwise the sealed bash, which honours argv[0] `sh`/`-sh` by entering
  POSIX mode.
- `bash --version`, `bash --help`, interactive, and login forms
  reach the real shell byte-identical argv: observable behaviour is
  unchanged.

### 9.1 Untrusted Script Exec: Sealed memfd (REQ-SHG-212)

Scanning an agent-writable script by path and then letting the real
shell re-open that path is a scan-then-exec TOCTOU race: content can
be swapped between the guard's read and bash's open (the window
spans the whole exec path). For untrusted-tier scripts the guard
therefore executes the SCANNED bytes:

1. Read the script from the `O_NOFOLLOW` fd used for tier
   classification (never re-opened by path).
2. Create a `memfd` via `rustix::fs::memfd_create` with
   `MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_EXEC` (ALLOW_SEALING is
   mandatory - without it the memfd is born with `F_SEAL_SEAL` and
   every `F_ADD_SEALS` fails EPERM; EXEC keeps the fd executable
   under `vm.memfd_noexec=1`, the Ubuntu 24.04 default). Write the
   exact scanned bytes, seal it
   (`F_ADD_SEALS`: `SEAL_SHRINK|SEAL_WRITE|SEAL_GROW|SEAL_SEAL`).
3. Clear `FD_CLOEXEC`; the fd is intentionally leaked past the
   guard's Rust drop scope so it survives the exec;
   `execve("/usr/lib/workspace-guard/sealed/bash", ["bash",
"/proc/self/fd/<n>", args...], clean_envp)`.

Observable difference: `$0` and `BASH_SOURCE` name the
`/proc/self/fd/<n>` path instead of the original script path. To
keep `$0`-relative scripts workable, the guard inserts
`SHG_SCRIPT_PATH=<canonical original path>` into the scrubbed
environment (REQ-SHG-213), after the allow-list filter so a
caller-supplied value cannot survive. Scripts that resolve sibling
files via `dirname "$0"`/`BASH_SOURCE` should prefer it:

```bash
_SELF="${BASH_SOURCE[0]:-$0}"
case "$_SELF" in /proc/self/fd/*) _SELF="${SHG_SCRIPT_PATH:-$_SELF}";; esac
```

The `case` guard (not a blanket `${SHG_SCRIPT_PATH:-...}`) is
required: the variable is inherited by child processes, so a nested
TRUSTED-tier script (exec'd by path, no staging) would otherwise
pick up its parent's path. Trusted-tier scripts are exec'd by path
unchanged: their content cannot be swapped by the agent.

---

## 10. Audit Logging

### 10.1 Log Format

```
v=1|ts=<RFC3339-UTC-Z>|event=block|exit=1|uid=<decimal>|cwd=<encoded>|argc=<decimal>|arg0=<encoded>|...|reason=<encoded>
```

Example:

```
v=1|ts=2026-07-27T14:32:01Z|event=block|exit=1|uid=1000|cwd=%2Fworkspace|argc=3|arg0=bash|arg1=-c|arg2=pkill%20-f%20opencode|reason=blocked%20command%3A%20pkill
```

The exact version, field order, byte-level percent encoding, argv boundaries,
strict parsing, and no-truncation rules are shared with SPEC-GIT-GUARD §7.1.
Assignment values remain complete forensic evidence; encoding is reversible and
performs no redaction.

### 10.2 Log Location and Timing

`/var/lib/workspace-guard/audit/shell-<real-uid>.log`, opened only within the verified
root-owned non-agent-writable audit directory. No HOME log or mirror is created.
The sink is not placed under `/var/log`, which is `root:syslog 0775` on
Debian/Ubuntu and so is group-writable.
The decimal UID comes directly from kernel `getuid()`. Directory-fd opening,
no-follow regular-file verification, `root:root` exact `0600`, locking, atomic
record append, sync, and failure diagnostics follow SPEC-GIT-GUARD §7.2. The file
is opened only after a block decision. Logging failure never bypasses the block
and is always surfaced through stderr and distinct tty.

---

## 11. Exit Codes

| Code | Meaning                                                                      |
| ---- | ---------------------------------------------------------------------------- |
| 0    | Allowed; real shell exit code (via exec)                                     |
| 1    | Policy block                                                                 |
| 2    | Validation error (null bytes, oversize input, nesting depth, malformed argv) |
| 3    | Not privileged (`AT_SECURE == 0`) or real shell unverifiable                 |

---

## 12. Deployment

### 12.1 Install (`scripts/install-shell-guard`, `make deploy-guard`)

Root-only. `make deploy-guard` (REQ-SHG-610) runs this script from the sealed
release tree `/var/lib/workspace-guard/deploy/current`. It is the only
sanctioned caller; `make install-shell-guard` hard-fails. All paths target the RESOLVED bash path (usrmerge:
`/bin` symlinks to `usr/bin`, so the divert and the guard land on
`/usr/bin/bash`). Flow:

1. Locate the prebuilt release binary (`SHG_GUARD_BIN` or
   `target/release/workspace-shell-guard`); the script never builds.
   Verify it is a valid ELF.
2. Refuse when `$0` is outside the published immutable release tree.
   The installer never stages a copy of itself: copying an agent-owned
   script into a root-owned directory would launder its provenance and
   let unreviewed code run as root unscanned (AUDIT-HARDENING-2026-11
   HG-16). The only sanctioned caller is `deploy-guard`, which invokes
   the installer from the published release.
3. Seal the stock bash as `/usr/lib/workspace-guard/sealed/bash`: create the
   sealed root root-owned mode 0700, copy from the resolved
   bash path (first install) or from `<bash>.distrib` (reconcile).
   `chown root:root`, `chmod 0700`, ELF-magic check. When
   `/usr/lib/workspace-guard/sealed/bash` is already `chattr +i`, the
   immutable flag
   itself proves ownership and mode; the chown/chmod step is
   skipped (it would fail EPERM).
   Lock it with `chattr +i`. Seal and lock dash the same way, and secure the
   audit sinks. A failure up to here changes no live file.
4. Record the `dpkg-divert` for bash, dash and a covered `/bin/sh` with
   `--no-rename`. The package copy in `sealed/pkg/` is made first, so the live
   path never goes missing.
5. Stage the guard beside each live path as `.<name>.guard-new` (root:root
   0755, `setcap cap_dac_override=ep`; the inline scanner gets no capability).
6. Probe the staged files at their live paths inside a private mount namespace
   (REQ-SHG-606), then swap them in, one rename per file. Each old file is kept
   as a hard link, `.<name>.guard-old`.
7. Install a root-owned executable checker at
   `/usr/lib/workspace-guard/apt-shell-check`, then register the apt
   post-invoke hook (`/etc/apt/apt.conf.d/99workspace-guard-shell`) to
   invoke that checker. The checker warns when the diverted shell changes;
   the hook never auto-reinstalls. Keeping shell logic out of the apt
   configuration avoids nested quoting failures during apt parsing.
8. Post-install verification (REQ-SHG-605): modes/owners/caps, sealed
   originals immutable, guard hash matches the release build, and the same
   probes as in step 6 against the live files. Then delete the `.guard-old`
   copies.

Any failure or signal from step 4 on puts the old files back from their hard
links and removes the diversions this run added (REQ-SHG-604). Stock bash comes
back only through the uninstaller. `deploy-guard` runs this script from inside
the git guard swap, so its failure also restores the git guard
(REQ-GGUARD-243). `scripts/lib/guard-swap.sh` holds the shared swap code.

Install is idempotent and reconciling (REQ-SHG-603): stale guard
hash, wrong caps, missing divert/hook, missing `+i`, or relaxed
sealed-shell mode are repaired; a fully healthy install is a no-op.

### 12.2 Uninstall (`make uninstall-shell-guard`)

1. Relax the seal: `chattr "-i" /usr/lib/workspace-guard/sealed/bash`
   (quoted flag; the policy pattern matches only the unquoted form).
2. Remove the guard binary at the bash path, then
   `dpkg-divert --remove --rename`: `<bash>.distrib` renames back
   over the now-absent path in a single rename. (dpkg-divert
   refuses to rename over a file that differs from the diverted
   original, so the guard binary must be removed first.) When the
   diversion is already gone (drift), copy the sealed shell back instead.
3. Remove `/usr/lib/workspace-guard/sealed/bash`, the apt hook, and its
   checker (restore
   `/bin/sh` the same way when covered).
4. Verify `bash --version`, `bash -c 'echo sh-ok'`, and
   `/bin/sh -c 'echo sh-ok'` succeed.

### 12.3 Makefile Targets and Operator Flow

```makefile
deploy-guard:             build, test, seal + install the guard stack (ROOT)
install-shell-guard:      REMOVED - hard-fails, names deploy-guard
uninstall-shell-guard:    sudo scripts/uninstall-shell-guard (ROOT)
shell-guard-check:        read-only health check (modes, caps, divert, +i, hash
                          vs deployed-release record, else the repo build)
```

`shell-guard-check` is caller-agnostic:

- Root and non-root callers use guarded `/bin/bash`. Effective UID 0 may run
  without `AT_SECURE`; non-root execution outside the installed capability
  context fails closed.
- The repo root resolves explicitly: first argument, else
  `SHG_REPO_ROOT`, else derivation from the script's own path.
  An explicitly supplied root must be an existing directory
  (exit 2 otherwise). Under an active guard the script is staged
  through a sealed memfd, so the derivation lands in
  `/proc/self/fd` and is rejected; with no resolvable root the
  check exits 2 with a remediation message. There is no cwd
  guessing and no silent skip of the config-owner checks.
- `getcap` lives in `/usr/sbin`, which the guard's PATH reset
  removes, so the check resolves it absolutely (`SHG_GETCAP`
  overrides for tests).
- `lsattr` on the 0700 root-only
  `/usr/lib/workspace-guard/sealed/bash` fails with EACCES
  for non-root callers; that is the installed posture, so the +i
  probe reports OK-with-note when the file is unreadable (drift is
  reported only when `lsattr` runs and shows no `+i`).

The canonical operator flow (`scripts/guard-operator.sh`, REQ-SHG-600)
wires the shell guard in alongside the git guard:

- `guard-up`: runs `shell-guard-check` and the git guard drift check;
  when either guard is `NOT INSTALLED`/`DRIFTED` it runs
  `make deploy-guard` once for the whole stack.
- `guard-refresh`: always runs `make deploy-guard`.
- `guard-down`: removes the shell guard FIRST (it wraps the shell
  everything else runs under), then the git guard.
- `guard-refresh`: reconciles the shell guard after the git guard
  (install is idempotent/reconciling, REQ-SHG-603).
- `guard-check`: runs both health checks; combined exit status.

### 12.4 Real-Linux Guest E2E

Authoritative end-to-end suite (REQ-SHG-805/806) is driven by a separate
real-Linux guest harness. The guest-side suite is self-contained bash (the
guest has no bats), with six phases:

0. **preflight**: root gate, clean-slate uninstall when a previous
   partial run left the guard in, stock-bash baseline hash.
1. **build**: `cargo build` (debug + release) with the guest's
   rustup env.
2. **standalone battery**: scratch guard copy +
   `cap_dac_override=ep` against a manual
   `/usr/lib/workspace-guard/sealed/bash`; the
   AT_SECURE gate (no-cap copy exits 3), the full 16-rule block
   matrix (incl. the command-scoped `alt-interp` rule and its
   invisibility proof in script bodies), argv classification, env
   hygiene (incl. `AMI_*` preservation), rlimits, trust tiers,
   sealed-memfd exec, audit (format, evidence fidelity), oversize bound,
   and fail-closed verify (relaxed sealed-shell mode exits 3).
3. **install lifecycle**: check reports NOT INSTALLED, install,
   check OK as root (via the sealed shell) AND as the non-root user
   through the installed guard (memfd staging, absolute getcap,
   note-only lsattr), structural assertions (seal, +i, caps, divert,
   hook, hash), live-fire through the installed `/bin/bash` as root
   and as the non-root `workspace` user (per-user audit),
   idempotent reinstall.
4. **survivability**: hook content, divert listing, login shells
   for the non-root user, the post-transaction repair loop.
5. **reconcile**: missing-hook and stale-binary drift are reported
   DRIFTED and repaired; fail-closed proof (cap-stripped guard
   exits 3 for non-root). Recovery is root running
   `sudo make deploy-guard` from a reviewed release; no working-tree
   install is exercised or permitted (REQ-SHG-805, HG-16).
6. **uninstall**: NOT INSTALLED afterwards, sealed original/divert/
   hook removed, `/bin/bash` byte-identical to the phase-0
   baseline, unguarded behaviour confirmed.

The suite is authoritative in the QEMU guest only: rootless
containers cannot establish AT_SECURE (their overlay stores file
capabilities as `user.overlay` xattrs the kernel never honors),
and Ubuntu hosts restrict unprivileged user namespaces via
AppArmor, so neither podman nor namespace nesting can substitute.

The script body follows the same pattern-dodge discipline as
`scripts/install-shell-guard`: it must run to completion (and be
re-runnable for cleanup) while the guard is active, so probe
strings are built by concatenation and no barred idiom appears
literally.

---

## 13. Rust Project Structure and build.rs

New binary in `Cargo.toml`:

```toml
[[bin]]
name = "workspace-shell-guard"
path = "src/shell_guard/main.rs"
```

```
src/shell_guard/main.rs     # bin root: argv classification, text
                            # acquisition, trust tiers, pattern scan,
                            # env allow-list, memfd/path exec
src/shell_guard/fd.rs       # sealed-memfd and raw-fd helpers
src/shell_guard/report.rs   # block report framing and audit sink
src/shell_guard/tests.rs    # unit tests
```

The bin root is the auditable core; `fd` and `report` are small
supporting submodules, and `tests` is compiled only under
`#[cfg(test)]`. `build.rs` parses
`config/shell_guard_policy.yaml` into a compiled
`SHELL_PATTERNS` table (`&[(&str /*id*/, &str /*regex*/, &str /*hint*/)]`)
and validates `config/shell_guard_policy_matrix.yaml`
against it (build fails on disagreement). Profile and dependency
constraints follow REQ-GIT-GUARD §13/§16 (`panic = "abort"`, full
RELRO, release overflow checks, static PIE, non-executable stack, stack
protection, `strip`, and final built/installed ELF verification; `std` + `libc`
+ `nix` + `rustix` + `regex`).
`shell_guard.rs` contains NO `unsafe` blocks: `AT_SECURE` is read
from `/proc/self/auxv`, `lstat` goes through `std::fs::symlink_metadata`,
immutable-flag reads use REQ-GGUARD-121's centralized reviewed wrapper, and
`memfd_create` uses the safe `rustix` wrapper (nix 0.29 does not expose
`MFD_EXEC`).

---

## 14. bats Suite (tests/shell/21-shell-guard.bats)

| Area                | Test classes                                                                                                                                                                                                                                                                                            |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| argv classification | `-c`, bundled `-xc`, `--` separator, `name args` operands, script file, unreadable script, interactive, login argv[0], null bytes, oversize                                                                                                                                                             |
| scanner             | non-UTF-8 input, patterns inside quotes match (documented false positive), quote-split evasion does NOT match (documented residual), 1 MiB bound                                                                                                                                                        |
| policy              | every pattern family: destructive set, `mkfs.*`, blocked shells (path-qualified `/usr/bin/zsh`, prefixed `env fish`, `busybox sh`, nested `bash -c` allowed), power verbs, kill matrix (§6.2), chattr/rm/swapoff flag gates, dd device prefixes, protected-path mounts                                  |
| suppression         | pipe sinks (`\| tail`, `\| tail -n N`, `2>&1 \| head`, `$(x \| tail)`), redirect targets (`> /dev/null`, `2>/dev/null`, `&> /dev/null`, `>/dev/null 2>&1`, `2>"/dev/null"`), null swallows (`\|\| true`, `\| true`, `\|\| :`), allowed controls (bare `tail file`, `true` after `;`/`&&`, `2>&1` alone) |
| trust tiers         | root-owned script scanned and blocked on policy match, agent-writable script full policy, memfd exec of scanned bytes (script-swap fixture stays blocked), `$0` divergence documented                                                                                                                   |
| env                 | BASH_ENV/functions/LD_* dropped, PATH reset, OPENCODE__/WORKSPACE__ preserved                                                                                                                                                                                                                           |
| logging             | canonical block format, complete evidence, log-open failure still blocks                                                                                                                                                                                                                                |
| install             | dry-run, idempotency, rollback on sanity-check failure, uninstall restores                                                                                                                                                                                                                              |

---

## 15. Security Properties

- The execution authority is the kernel ([SPEC-EXEC-POLICY](SPEC-EXEC-POLICY.md)):
  this guard is the content-policy layer. A `kernel-authoritative` rule's
  security property is held by the kernel hook rather than by the text scan.
- A non-root agent CANNOT execute the real shell directly: it is
  0700 root:root and immutable.
- A non-root agent CANNOT bypass the guard via env injection:
  allow-list env, `secure_getenv()`, `AT_SECURE` gate.
- A non-root agent CANNOT escalate through the guard: file caps
  (not SUID) mean euid never changes, and caps are cleared by the
  kernel on the final `execve()`.
- Scanned blocks are unconditional for all users including root. Automation
  cannot bypass a block through the backing interpreter.
- Blocked invocations are always logged; logging failure never
  downgrades a block.
- A non-root agent CANNOT escape to an unguarded shell from within
  the guarded pair: other shell names are blocked by word-boundary
  pattern anywhere in the text, and nested `bash`/`sh` re-enters the
  guard.
- Common invocations (path-qualified names, `sudo`/`env` prefixes,
  `$( )` nesting, function bodies) match because word-boundary
  patterns fire anywhere in the raw text; the evasion classes that
  remain (quote-splitting, variable indirection) are documented in
  §16.

---

## 16. Known Residual Risks

- **Interpreter indirection**: `python3 -c 'import os; os.kill(...)'`
  or `perl -e 'system "pkill", "x"'` perform the same syscalls
  without a blocked command name. This is closed by the exclusive
  execution posture: `bprm_check` denies non-allowlisted interpreter
  hashes and the `task_kill`/effect hooks deny the syscall
  ([SPEC-EXEC-POLICY](SPEC-EXEC-POLICY.md)). Until the authority is
  attached it is bounded by the binary lock (SPEC-BINARY-LOCK) and
  auditd (SPEC-AUDIT) rather than by this guard.
- **Dynamic eval**: `eval "$x"` where `$x` expands to a blocked
  command is not statically knowable. Static-literal eval IS scanned
  (REQ-SHG-305): the literal appears in the raw text. The effect of any
  resulting command is enforced by the kernel authority
  ([SPEC-EXEC-POLICY](SPEC-EXEC-POLICY.md)), so the evasion no longer
  grants a capability.
- **Quote-splitting evasion**: `pki''ll`, `p\kill`, `$'pki'LL`-style
  reassembly produces a blocked command whose raw text never
  contains it. Raw-text matching cannot see through shell word
  reassembly (REQ-SHG-208). Containment for the agent is that these
  forms are conspicuous in review and audit, unlike the one-character
  suppression idioms this guard exists to kill.
- **Quoted-text false positives**: patterns match inside quotes and comments
  (`echo "use | tail"` blocks). Automation must avoid ambiguous raw text
  (REQ-SHG-207).
- **dd symlink indirection**: `dd of=` matching is prefix-based on
  the literal path; a symlink to a block device under a non-device
  path is not resolved (no canonicalisation in a text scan).
- **Alternative shells**: invocation of other shells from within a
  guarded shell is blocked by basename (§6 step 2). The residual is
  a shell binary renamed or copied to an unlisted name (e.g. a
  user-compiled zsh at `~/bin/mysh`), which basename matching cannot
  recognise. This is closed by the content-hash allowlist of
  [SPEC-EXEC-POLICY](SPEC-EXEC-POLICY.md) (REQ-EXEC-111); the textual
  rule is dispositioned `kernel-authoritative` and retired after proof.
- **logind over D-Bus**: `dbus-send`/`busctl` to
  `org.freedesktop.login1.Manager.PowerOff` bypasses the `systemctl`
  verb block. Documented; containment is a D-Bus policy concern.
- **Script-scan gap**: an unreadable script file passes through
  unwatched (REQ-SHG-202); the real shell then fails identically for
  the non-root agent, so the gap is root-adjacent only.
- **Trusted-tier indirection**: a root-owned script in the trusted tier is
  not raw-text scanned. If existing root-owned content evaluates
  caller-controlled input (e.g. a system script doing `eval "$1"`), the
  agent could route a blocked idiom through it. Operators should treat any
  argument-evaluating root-owned script as a defect.
- **Interpreter-internal suppression**: a Python child that calls
  `subprocess.run(..., stdout=subprocess.DEVNULL)` hides output
  without shell grammar. Not detectable at this layer (REQ-SHG-NG-07).
- **memfd `$0` divergence**: untrusted scripts observe
  `/proc/self/fd/<n>` as `$0`/`BASH_SOURCE` (§9.1); the guard
  publishes the canonical original path as `SHG_SCRIPT_PATH`
  (REQ-SHG-213) so `$0`-relative scripts can recover it.

---

## 17. Non-Goals

Per REQ-SHELL-GUARD §11: this layer is a text-policy wrapper. The kernel
authority of [SPEC-EXEC-POLICY](SPEC-EXEC-POLICY.md) owns interpreter-syscall
control. The guarded pair is bash and sh; other shells are blocked, and their
kernel deny is the authority. The guard blocks or allows without prompts. It
uses raw-text matching without a full POSIX parser. Agent-side config stays
outside its scope. The execution authority is the kernel layer.

---

## 18. Rule Disposition

Every rule in `config/shell_guard_policy.yaml` has a disposition naming its
single owner. The normative table is
[SPEC-EXEC-POLICY §7](SPEC-EXEC-POLICY.md#7-rule-disposition-matrix); the
summary is below. Dispositions: **EX** exec owner (the eBPF LSM allowlist
denies the binary by content), **FS** filesystem owner (AppArmor), **EF**
effects owner (AppArmor: mount, signal, socket family), **KC** kernel-code
owner (Lockdown), **CA** capability owner (capability LSM + bounding set),
**HY** hybrid (exec denies the binary; the text rule covers argv), **CP**
content (no kernel-observable effect; stays here), **SL** session
(environment/privilege rather than a pattern).

| Rule id | Disposition | Owner enforcement / note |
| --- | --- | --- |
| `power-verb` | EX | exec deny by hash + polkit |
| `process-by-name` | EX | exec deny by hash |
| `power-command` | EX | exec deny by hash; kexec also KC |
| `fs-destroy` | EX | exec deny by hash |
| `alt-shell` | EX | exec allowlist (hash defeats rename/copy) |
| `busybox-shell` | HY | exec denies `busybox`; `sh` arg is argv |
| `kill-mass` | EF | AppArmor denies signals outside the tree |
| `chattr-strip` | FS | write deny on policy; no `CAP_LINUX_IMMUTABLE` |
| `rm-rootfs` | CP | filesystem permission; behavioral contract |
| `dd-device` | FS | AppArmor denies device writes |
| `mount-protected` | EF | AppArmor denies mount |
| `swap-teardown` | EX | exec deny by hash |
| `suppress-pipe` | CP | none (text/UX contract) |
| `suppress-null` | CP | none (text/UX contract) |
| `suppress-swallow` | CP | none (text/UX contract) |
| `alt-interp` | EX | exec denies non-allowlisted interpreter hashes |
| `podman-command` | EX | exec deny by hash |
| `system-manager-command` | EX | exec deny by hash; shell guard blocks the direct mutating command |
| `system-admin-command` | EX | exec deny by hash; shell guard blocks the direct admin command |
| `port-kill` | EX | exec deny by hash; shell guard blocks the direct port-kill command |
| `inline-shell` | CP | `-c` arg not readable at `bprm_check` |
| `uv-inline-interp` | CP | argv-dependent |
| `inline-code-channel` | CP | shell grammar rather than a syscall |
| environment sanitisation (§8) | SL | session layer |
| `AT_SECURE` gate (§3.2) | SL | privilege model |
| untrusted-script memfd staging (§9.1) | SL | session/wrapper |

Inline rules are implemented by the shared inline engine (§20) and retain
their `content` dispositions. The engine is shared with the CI scanner; the
CI consumer uses the same enforcement rules.

A new rule added to the policy file without a disposition row in
SPEC-EXEC-POLICY §7 fails the REQ-EXEC-151 gate.

---

## 19. Report-Only Rule Mode

Each pattern in `config/shell_guard_policy.yaml` carries an optional `mode`
(`block`, the default, or `report`), consumed by REQ-SHG-320. `block` keeps
the original behaviour: the first matching rule terminates the command with
exit 1. `report` is the observation half of the two-layer prevention model
for the service-killing class. On a hit it renders a `REPORTED:` notice to
stderr and the controlling tty, appends `report rule: <id>` to the audit sink,
and then continues to `exec_real` unchanged; report hits never alter the exit
status.

Codegen (`build_shell_guard.rs`) threads `mode` into the generated
`SHELL_PATTERNS` tuple (`id`, `regex`, `hint`, `scope`, `mode`) and validates
at build time that each pattern has a policy-matrix case whose `expect`
matches its mode (`blocked` for `block`, `reported` for `report`), so a report
rule cannot be added without an answer. The runtime decision is
`should_block(rule) = rule.mode != "report"`; the renderer is
`report::report_notice`.

The policy matrix is evaluated mode-aware. `expect: blocked` requires the
matched rule to be `mode: block`; `expect: reported` requires it to be
`mode: report`; and `expect: allowed` requires that no `block`-mode rule
matches. Because a `report` hit is non-blocking, an `allowed` case may still
hit a report rule and remains `allowed` - the notice is its only effect. This
happens deliberately for the service-killing class: the anchored `port-kill`
block rule exempts `sudo fuser -k` from blocking, while the `scope: both`
`report-port-kill` rule still observes it.

The report rules (`report-port-kill`, `report-orphan-remove`,
`report-network-remove`, `report-mass-container-rm`,
`report-cross-unit-control`, `report-compose-run`) are `scope: both`, so they
also observe untrusted script bodies, and are ordered after the block rules so
a command already covered by a block rule reports the block rule first. They
are report-only first: promotion to `block` follows once the false-positive
rate is known.

## 20. Reusable Inline Detection Engine And Scanner

### 20.1 Ownership

Inline detection is implemented once, in Rust, in the guard. The shell guard
consumes the library in-process. A scanner entrypoint built from the same
binary serves WORKSPACE-CI. The CI checker carries no rule, mask, decode, or
matching implementation.

### 20.2 Entrypoint

The scanner is a separate copy of the guard binary (HG-13):

- path: `/usr/lib/workspace-guard/inline-scan`
- owner: root:root
- mode: 0755
- file capabilities: none; its own inode, never a hardlink of the guard
- parent chain: root-owned, with group and other write denied
- sealed root: unchanged, root:root mode 0700; the scanner is not inside it

A hardlink would share the guard inode and its `cap_dac_override=ep`, so an
agent running the scanner directly could read any root file. The copy has no
file capabilities. A non-root scanner also clears every capability set
before it reads a request path, and exits 2 if any remains.

The entrypoint dispatches only when `argv[0]` names `inline-scan` and
`/proc/self/exe` is the installed path. It serves scanner requests only.
`make deploy-guard` installs the copy with the guard and removes any
obsolete `sealed/inline-scan`.

### 20.3 Policy Schema Extensions

The canonical inline policy is root-owned guard configuration compiled at
build time. Each rule carries:

- `id`, `regex`, `category`, `reason`, `hint`
- `contexts`: one or more of `file`, `command`, `script`
- `mask`: whether allowed constructs apply before matching
- `exemptible`: whether a consumer path exemption may suppress the finding
- `mode`: `block` or `report`

Allowed constructs and decode depth are declared in the same policy.

The shell guard evaluates `command` and `script` contexts. The CI scanner
evaluates `file` contexts. A rule may apply to more than one context.

### 20.4 Scanner Protocol

The scanner reads one JSON request on standard input:

- `schema`: request schema version
- `files`: array of `{path, language}` entries

It writes one JSON response on standard output:

- `schema`: response schema version
- `findings`: array of `{path, rule, category, line, column, view, matched,
  reason, hint, block, exemptible}`

Rules are evaluated in declared order. Every finding is returned. The
consumer applies path exemptions and reporting. A schema mismatch is an error.

Schema 2 returns the shared decode views instead of findings. The request adds
`decode_depth`. The response carries one entry per file:

- `files`: array of `{path, views}`
- `views`: array of `{name, text, offsets}`, where `offsets` maps every view
  byte back to the original file.

The trusted-exec checker matches its own rule table against these views, so the
decode implementation exists once, in the guard.

Input is strict UTF-8. Invalid UTF-8 or NUL bytes in a selected file fail the
request. There is no secondary decode path.

### 20.5 Structural Substitution Rule

The policy declares `interp-substitution-inline`. It matches text that
reconstructs an interpreter inline token through parameter substitution. It
evaluates the original text (`mask: false`) and is non-exemptible. It applies
to all contexts.

### 20.6 CI Consumer

WORKSPACE-CI verifies the scanner before use:

- regular file
- owner root
- mode 0755
- sealed parent chain
- supported response schema

An absent, unreadable, incompatible, or failed scanner fails the CI check.
CI consumes the one scanner. The guard is installed before the CI artifact.

### 20.7 Tests

- Guard unit tests cover the engine, allowed constructs, decode views,
  contexts, and the structural substitution rule.
- Shared conformance vectors prove that the shell guard and the CI consumer
  return identical findings for the same text, language, and context.
- The scanner protocol is tested for schema mismatch, invalid UTF-8, NUL
  bytes, and an empty batch.
- A constant/document consistency test proves the sealed path constants match
  the documented fixed paths.
- A documentation test rejects obsolete real-shell paths in normative documents.
