# Requirements: WORKSPACE-GUARD SUID Guard Framework (Git PoC)

**Date:** 2026-05-18
**Updated:** 2026-06-24
**Status:** ACTIVE
**Type:** Requirements

---

## Background

The current git-guard is a 337-line bash script at `workspace/scripts/utils/git-guard`. It intercepts git commands by being placed first in PATH, blocks destructive operations, and enforces WORKSPACE-CI contracts on commit/push. However, a bash wrapper is inherently bypassable: the source is readable, logic can be understood and circumvented, and it relies on PATH ordering alone.

The replacement is a **Rust binary** installed as a **capability-enabled** executable at `/usr/bin/git`, with the real git binary relocated to `/usr/bin/git.original` (owner root, mode 700). The guard validates all arguments in compiled code, sanitises the execution environment, and only then `execve()`s the real git. A user who reads the binary cannot trivially bypass it because:

1. The real git at `/usr/bin/git.original` is mode 700 root:root: unreadable and unexecutable by non-root.
2. No sudoers rule allows direct execution of git.original.
3. The guard itself ships as a compiled Rust binary. No readable script is
   installed.

For environments where file capabilities are unavailable (PRoot, containers running as root), a **root-only mode** (`--features root-only`) provides a soft barrier with the same policy engine.

This document specifies the requirements for the Rust binary. The installation/deployment procedure is specified in [SPEC-GIT-GUARD-DEPLOYMENT](../specifications/SPEC-GIT-GUARD-DEPLOYMENT.md) and is handled by `make build-guard` and `make deploy-guard`.

---

## Core Requirements

### 1. Privileged Execution Model

- **REQ-GGUARD-001**: The binary shall be installed at `/usr/bin/git` with owner root:root and mode 0755, with file capabilities `cap_setpcap,cap_chown,cap_dac_override,cap_fowner=ep` (host-exec deployment class). The guard shall loan only `cap_dac_override` to `/usr/bin/git.original`; `cap_setpcap`, `cap_chown`, and `cap_fowner` remain guard-only. `cap_fsetid` is not required because the guarded ownership and mode reconciliation does not preserve set-ID bits.
- **REQ-GGUARD-002**: The real git binary shall reside at `/usr/bin/git.original` with owner root:root and mode 0700.
- **REQ-GGUARD-003**: In capability mode, the binary shall read the root-owned
  deployment class and verify every capability required by REQ-GGUARD-001 using
  kernel process-capability state. `host-exec` shall require each capability in
  both the Effective and Permitted sets and shall require
  `PR_GET_NO_NEW_PRIVS == 0`. `sandbox-service` shall require each capability in
  both the Ambient and Permitted sets before promoting it to Effective. A
  missing, untrusted, or unknown deployment class shall fail closed. In
  root-only mode, the binary shall instead require `geteuid() == 0`.
- **REQ-GGUARD-004**: If any capability-mode verification required by
  REQ-GGUARD-003 fails, or effective UID is not 0 in root-only mode, the binary
  shall refuse to operate and exit with code 3 before argument policy or real
  Git execution. The diagnostic shall identify the failed deployment or
  privilege condition without weakening the fail-closed decision.
- **REQ-GGUARD-005**: The binary shall call `execve()` with an **absolute path** to `/usr/bin/git.original`: never `execvp()` or PATH-based lookup.
- **REQ-GGUARD-006**: Before execution, the binary shall inspect
  `/usr/bin/git.original` without following symlinks and verify that the path
  itself is an existing regular file, is owned by uid 0 and gid 0, has mode
  exactly `0700` including no setuid, setgid, or sticky bits, and is not the
  running guard's inode. Any failure shall exit with code 3 before executing
  real Git.
- **REQ-GGUARD-007**: The binary shall NOT use `system()`, PATH-resolved
  executables, shell `-c`, stdin-delivered code, generated executable text, or
  a general shell invocation. All subprocesses shall use absolute executable
  paths and explicit argument vectors. The sole shell exception is the
  REQ-GGUARD-083 contract runner: after deployment integrity verification, the
  guard may execute exactly `/bin/bash` with exactly
  `/opt/workspace-ci/lib/checks_quality.sh` as its script argument. That runner
  shall use no `-c`, shall clear and rebuild its environment from the guard's
  sanitized environment contract plus the REQ-GGUARD-084 bindings, and shall
  enforce the configured contract timeout. No agent-writable script path is
  permitted.

### 2. Argument Parsing

- **REQ-GGUARD-010**: The binary shall validate the complete raw argument
  vector before policy decisions and shall handle Git's `--` option separator
  in the applicable command context. Arguments after that separator are data
  or pathspecs and shall not be interpreted as Git flags by the guard. The
  original argument vector shall be forwarded unchanged. A blocked subcommand
  identified before its separator remains blocked.
- **REQ-GGUARD-011**: The binary shall identify the Git subcommand by parsing
  Git's global-option grammar. Selecting the first non-dash token is
  insufficient. It
  shall classify leading global options as: terminal query options that admit
  no subcommand, modifier options with no operand, and value-taking options
  whose separate or attached operand must be consumed. At minimum, operand
  handling shall cover `-C`, `-c`, `--git-dir`, `--work-tree`, `--namespace`,
  `--config-env`, and the hidden `--shallow-file <path>` global that
  fetch-pack passes to the index-pack helper it spawns; repeated `-C` options
  shall be supported. `-C` is a
  directory-changing option and shall never be interpreted as a config key.
  The parsed location options (`-C`, `--git-dir`, `--work-tree`, separate and
  attached forms) shall be shared with repository resolution, ownership
  locking, and the workspace contract check, so every consumer targets the
  same repository as the forwarded invocation; a post-subcommand `-C` is
  command-local (message reuse) and shall not relocate the repository.
  The first positional token remaining after valid global modifiers and their
  operands is the subcommand. If a terminal option is present or no subcommand
  exists, the invocation shall pass through unchanged. An unknown leading
  option whose arity prevents reliable subcommand identification shall fail
  closed with exit code 2 rather than permit a later destructive subcommand to
  evade classification.
- **REQ-GGUARD-012**: The binary shall exactly classify every policy-relevant
  Git subcommand declared in `config/git_guard_subcommands.yaml`: blocked,
  sudo-gated, partial, contract-check, capability-loan,
  mutating/reconciliation, and read-only sanitization (REQ-GGUARD-043)
  categories.
  Harmless standard commands need no registry entry. Subcommand matching shall
  be byte-exact after valid global-option parsing; the guard shall not invent
  abbreviations or prefix expansion because Git may resolve an unmatched name
  as an external `git-<name>` command. Every configured policy-relevant command
  shall have build-time validation and policy-matrix coverage. Git upgrades
  shall include an audit for newly introduced policy-relevant commands.
- **REQ-GGUARD-013**: If the identified subcommand is not in a configured
  policy-relevant category and does not begin with `-`, the guard shall pass the
  original argv to real Git without raising any Ambient capability. The guard's
  own Effective `cap_dac_override` may authorize the `execve()` permission check
  on `/usr/bin/git.original`, but real Git and any alias or external
  `git-<name>` helper shall begin with no capabilities after exec. Commands that
  legitimately require access to root-owned repository state shall be listed
  explicitly in the compiled `capability_loan` category; only that category may
  receive Ambient `cap_dac_override`. No-subcommand and terminal-query
  invocations are also capless.
- **REQ-GGUARD-014**: Linux process argv cannot contain an embedded null byte,
  so null handling is an internal conversion invariant rather than an external
  input boundary. The binary shall preserve every argument byte exactly,
  including non-UTF-8 bytes, when constructing the `execve()` vector. If any
  internally constructed argument cannot be represented as a `CString` because
  it contains an embedded null, conversion shall fail closed with exit code 2.
  The binary shall never substitute, truncate, lossy-convert, or silently drop
  an argument.

### 3. Destructive Command Blocks (Unconditional)

- **REQ-GGUARD-020**: Every exact subcommand in the compiled `blocked`
  category of `config/git_guard_subcommands.yaml` shall be unconditionally
  blocked for all users, including root, with exit code 1. The policy file is
  the single command-list authority.
  Build-time validation and the policy matrix shall require at least one block
  case for every entry, including destructive plumbing commands.
- **REQ-GGUARD-020a**: Every exact subcommand in the compiled `sudo_gated`
  category shall be denied to non-root users and allowed only for an effective
  UID 0 operator invocation, subject to any unconditional destructive-form
  checks. The category currently covers `submodule`, `checkout`, `switch`,
  `restore`, and `stash`; the policy file remains authoritative.
- **REQ-GGUARD-020b**: Every exact subcommand in the compiled `partial`
  category shall run its command-specific policy before execution. In
  particular, `git rm --cached` may pass because it preserves worktree files
  while other `git rm` forms are blocked; `git rebase --continue`, `--abort`,
  and `--skip` may pass to recover an existing operation while starting or
  rewriting a rebase is blocked. Partial commands shall have both blocked and
  allowed matrix cases for each sanctioned distinction.
- **REQ-GGUARD-021**: A blocked invocation shall produce one reversibly escaped,
  unambiguous report containing the blocked command with stable argument
  boundaries, the policy reason, one RFC3339 UTC `Z` timestamp, and the remediation
  hint. The guard shall always attempt stderr delivery and shall also attempt
  `/dev/tty` delivery when a controlling terminal exists and is not the same
  terminal as stderr. Sameness shall be established from terminal/session
  identity. Pathname, inode, and ordinary file-device identity are
  insufficient: `/dev/tty`
  may alias the same pseudoterminal through different filesystem metadata. It
  shall not print the report twice to the same terminal. Failure to open,
  identify, or completely write either destination shall be surfaced through
  any surviving destination but shall never permit the invocation or change exit
  code 1. Redirecting stderr shall not suppress a distinct controlling-terminal
  report. If stderr is a terminal but its terminal identity cannot be established,
  the guard shall retain the already-attempted stderr report and skip the tty
  copy rather than risk duplicate terminal output.
- **REQ-GGUARD-021a**: Every allowed invocation of a `sudo_gated` subcommand by
  an effective-UID-0 operator shall append exactly one `event=allow` audit
  record before real Git runs. The record shall follow the audit grammar of
  SPEC-GIT-GUARD section 7.1 with `exit=0`, the caller's real UID, the
  percent-encoded working directory, `argc` plus contiguous indexed `argN`
  arguments, the `subcommand`, and a stable reason. A failure to persist the
  record shall abort the invocation as guard-unavailable (exit 3), so a
  privileged operation never runs without its evidence. Non-root invocations
  and non-`sudo_gated` subcommands produce no such record, and the record never
  changes the invocation's outcome.

### 4. Destructive Command Options

- **REQ-GGUARD-030**: Destructive options shall be interpreted only through the
  identified subcommand's option grammar, including value-taking options,
  attached short forms, and the applicable `--` separator. Flag-like option
  operands and post-separator data shall never be classified as options. The
  policy shall enforce at least:
  - `reset` is governed by the unconditional blocked-subcommand category;
    `--hard` is not globally rescanned.
  - Hook-bypass `--no-verify` and any command-specific short alias are blocked
    for every Git command that defines them as options. A short token such as
    `-n` with a different meaning under another command remains allowed.
  - `push` blocks every force mechanism defined by REQ-GGUARD-052.
  - `tag` blocks `--force` and `-f` when they are actual tag options.
  - `branch` blocks `--force` and `-f` when they are actual branch options;
    force-delete and force-rename forms remain governed by their specific
    rules.
  Every blocked command-option pair shall have operand-lookalike and
  post-separator allowed controls in the policy matrix. Remediation text shall
  name only options that the same rule permits.
- **REQ-GGUARD-031**: Before subcommand discovery, the parser shall validate
  exactly the config-bearing global forms accepted by the pinned Git version:
  `-c name=value`, attached `-cname=value`, and
  `--config-env=name=environment_variable`. It shall consume each complete
  option, extract and retain only the config key, and compare the key
  case-insensitively against the compiled dangerous and sudo-gated patterns.
  If any repeated override contains a blocked key, the invocation shall be
  blocked. Config values and environment-variable names shall never enter block
  reports or audit logs. `-C <path>` is a directory-changing option and shall
  never be interpreted as config. Nonstandard `--config` forms and tokens after
  subcommand discovery or the applicable `--` separator shall not be treated as
  global config options. Malformed forms shall remain byte-identical for Git to
  reject unless their unknown arity makes reliable subcommand identification
  impossible under REQ-GGUARD-011.

### 5. Dangerous Git Config Key Injection

- **REQ-GGUARD-040**: `config/git_guard_config_keys.yaml` shall be the sole
  authority for dangerous and sudo-gated Git config-key patterns. Every policy
  entry shall declare its
  pattern, enforcement class, threat class, and concrete reason. Required threat
  classes are command execution, hook/alias execution, filter/merge/pager
  execution, credential redirection, transport/protocol changes,
  repository/worktree redirection, remote fetch/push redirection, integrity
  bypass, and narrowly justified operator identity/editor settings. Command
  execution, credential/transport redirection, repository redirection, and
  integrity-bypass entries shall remain unconditional for all users. Only
  explicitly justified operator settings may be sudo-gated. Every pattern shall
  have a blocked positive case and a near-match allowed control, and each pinned
  Git upgrade shall audit newly added executable or redirecting config keys.
- **REQ-GGUARD-041**: A separate or attached `-c` payload shall be split on
  the first `=` when present; all remaining bytes belong to the value and shall
  not influence config-key policy and shall never be altered; the original value
  remains complete report/audit evidence under REQ-GGUARD-093. When `=` is absent, the complete
  payload is the key because Git assigns implicit boolean true. The key shall be
  non-empty and inspectable under the guard's explicit ASCII Git-key grammar,
  normalized with ASCII case folding, split into key segments, and matched
  against the compiled policy. A non-ASCII, non-UTF-8, empty, or otherwise
  uninspectable key shall fail closed with exit code 2 rather than become an
  empty/non-matching key. Separate and attached forms shall produce identical
  policy decisions.
- **REQ-GGUARD-042**: Syntactically valid config-bearing global options whose
  keys are classified as allowed by the authoritative catalog shall be passed
  to real Git with their original argv bytes unchanged. Key normalization is
  policy-only and shall not rewrite the forwarded argument. Config values shall
  remain opaque to policy but shall appear byte-exactly in diagnostics and audit
  evidence under reversible escaping. This
  argv-preservation rule does not disable mandatory inherited-environment
  sanitization and does not override REQ-GGUARD-041 rejection of malformed or
  uninspectable keys.

### 5A. Read-Only Invocation Sanitization

- **REQ-GGUARD-043**: The exact-subcommand `read_only` category in
  `config/git_guard_subcommands.yaml` shall be the sole authority for
  read-only sanitization qualification. A command shape may be listed only
  when, in that shape, real Git can execute no configured program (no hooks,
  aliases, filters, fsmonitor/query helpers, transport or remote helpers, or
  diff/merge/textconv/pager drivers beyond the sanitized environment), can
  contact no transport, can write no ref and no config, and can mutate no
  working-tree or index state other than taking or refreshing the index lock.
  The initial inventory is exactly: `log`, `show`, `status`, `diff`,
  `rev-parse`, `ls-files`, `cat-file`, `blame`, `shortlog`, `describe`,
  `var`, `for-each-ref`, `show-ref`, `name-rev`, `whatchanged`, `grep`,
  `check-ignore`, `check-attr`; `config` only in read shape (`--list`/`-l`,
  or `--get`/`--get-all`/`--get-regexp`/`--get-urlmatch`, or exactly one key
  positional, with display modifiers only); `remote` only bare, `list`, or
  `get-url`. A `config` shape carrying any write option (`--add`, `--unset`,
  `--unset-all`, `--replace-all`, `--rename-section`, `--remove-section`,
  `--edit`) or two or more positionals is not read-only. Qualification is
  byte-exact on the parsed subcommand with no abbreviation or prefix
  expansion and follows the pinned command grammar for shape
  classification; a failed or ambiguous shape check disqualifies the
  invocation. Build-time validation and the policy matrix shall cover every
  entry with a positive sanitize case and a negative non-read-only block
  case, and every pinned Git upgrade shall re-audit the inventory.
- **REQ-GGUARD-044**: When the identified subcommand qualifies as `read_only`
  under REQ-GGUARD-043 and the leading global-option region contains
  config-bearing options whose keys match the dangerous class of
  REQ-GGUARD-040, the guard shall remove each complete offending option (the
  flag token and, for separate-operand forms, its operand token) from
  the argv forwarded to real Git, shall forward every retained argument
  byte-identically in the original order, and shall proceed without
  blocking, identically for root and non-root. Only dangerous-class keys
  qualify: any flagged sudo-gated key retains REQ-GGUARD-068 treatment for
  non-root, and every repeated flagged occurrence is removed. No byte of a
  removed option shall reach real Git. Options after subcommand discovery or
  the applicable `--` separator are command-scoped and shall never be
  removed. The subcommand and all command-scoped arguments always survive.
  An invocation with no flagged dangerous key shall be forwarded completely
  unchanged, with no report and no audit record.
- **REQ-GGUARD-045**: Every sanitized invocation shall produce exactly one
  `SANITIZED:` report before real Git starts, delivered to stderr and, when
  distinct under the REQ-GGUARD-021 terminal-identity rule, to the
  controlling terminal, using this exact ASCII grammar followed by exactly
  one final newline:
  `SANITIZED: ts=<RFC3339-UTC-Z>|subcommand=<name>|drops=<decimal>|drop0=<encoded>|...|dropM=<encoded>|argc=<decimal>|arg0=<encoded>|...|argN=<encoded>`.
  `drops` counts removed argv tokens; each `dropK` field carries one removed
  token's exact original bytes in original order; `argc`/`argK` carry the
  complete pre-strip argv with boundaries preserved; dynamic values use the
  REQ-GGUARD-091 uppercase `%HH` encoding. The guard shall never emit this
  or any report to stdout (REQ-GGUARD-113). The guard shall additionally
  attempt exactly one authoritative audit append under the
  REQ-GGUARD-090..093 contract with event class `sanitize`, `exit=0`, and
  the same evidence fields; a `sanitize` event is not a REQ-GGUARD-112
  runtime warning. Delivery is evidence-mandatory: a report or audit failure
  before real Git starts shall fail closed as typed `GuardUnavailable` exit
  3 with no Git execution, and shall never permit an unreported or
  unpersisted rewrite. Operator reroute: the environment variable
  `WORKSPACE_GUARD_SANITIZED_SINK` selects the terminal-report channel only,
  `stderr` (default, also when unset) or `liveaudit` (append the report to a
  `.liveaudit` file in the working directory, keeping tool stderr clean);
  any other value is a `GuardUnavailable` failure. The reroute affects only
  the terminal report; the REQ-GGUARD-090..093 audit append stays mandatory
  in both modes, and stdout is never used.
- **REQ-GGUARD-046**: Read-only sanitization shall preserve every other rule.
  The following shall remain exact policy-matrix obligations:
  dangerous-class config keys on every subcommand not qualifying under
  REQ-GGUARD-043, including `fetch`, `clone`, `ls-remote`, `push`,
  `commit`, and every hook-running or transport command; sudo-gated keys for
  non-root in all shapes; `--no-verify` on every command defining it and its
  command-grammar short aliases per REQ-GGUARD-030; `git config
  <dangerous-key> <value>` writes in every shape; and
  `--upload-pack`/`--receive-pack`/`--exec`. An invocation whose subcommand
  did not resolve, or whose qualification is ambiguous, shall never
  sanitize: flagged dangerous keys block under the existing rules (fail
  closed). The strip shall only remove complete options; it shall never
  add, reorder, rewrite, or re-encode retained bytes, and the forwarded argv
  minus the removed options shall be the only difference from the caller's
  argv.

### 6. Subcommand-Specific Blocks

- **REQ-GGUARD-050**: The exact top-level `stash` subcommand shall be in the
  compiled `sudo_gated` category and shall exit 1 for every non-root user before
  stash-operation parsing. This covers bare `stash` and every operation,
  including `push`, legacy `save`, `pop`, `apply`, `list`, `show`, `drop`, and
  `clear`; non-root operands and `--` shall not weaken the top-level denial. An
  effective UID 0 operator invocation shall be allowed for the whole
  subcommand. Because a mutating stash unlinks and recreates worktree files and
  can otherwise run against root-owned immutable policy files, a root
  invocation shall also be classified as a mutating/reconciliation subcommand
  (REQ-GGUARD-175) so it takes the per-invocation ownership lock and the
  post-run policy reconcile. The non-root block report shall direct the
  operator to `sudo git stash`; agents shall keep using the sanctioned
  `AGENTS.md` alternatives (a temporary worktree for baseline comparisons, or
  `git diff` output for snapshots).
- **REQ-GGUARD-051**: The `branch` command shall block branch-force semantics
  beyond the literal `-D` spelling. Block forced deletion (`-D` and every
  delete-plus-force combination), forced create/reset (`-f` or `--force`),
  forced rename (`-M` and move-plus-force), and forced copy (`-C` and
  copy-plus-force). Short-option clusters and every equivalent long-option form
  accepted by the pinned Git parser shall produce the same decision. Safe
  delete `-d`, move `-m`, and copy `-c` shall remain allowed when force is
  absent. Branch option interpretation shall stop at its applicable `--`, and
  post-separator operands shall not be classified as force options.
- **REQ-GGUARD-052**: The `push` command shall block force-push semantics for
  every user, covering forms beyond literal force flags. Block `-f` in every valid short
  cluster, `--force`, bare and value-bearing `--force-with-lease`, refspecs whose
  force marker is a leading `+`, and `--mirror`. Equivalent option spellings
  accepted by the pinned Git parser shall produce the same decision. The guard
  shall also reject a push whose effective trusted repository configuration
  supplies a force refspec through `remote.*.push` or enables
  `remote.*.mirror`; these keys shall be unconditional dangerous catalog
  entries so new unsafe defaults cannot be set through guarded config paths.
  Push option interpretation shall stop at its applicable `--`, but refspec
  classification shall continue because post-separator operands are still
  refspecs and a leading `+` still requests force.
  `--force-if-includes` alone is not a force mechanism. Every force-push block
  shall exit 1 and its hint shall recommend an ordinary non-forced push, never a
  different force mechanism.
- **REQ-GGUARD-053**: A `push` process with a controlling terminal shall be
  blocked unless it is in that terminal's foreground process group. Read
  `/proc/self/stat`, locate the final `)` terminating `comm`, and parse absolute
  fields 5 (`pgrp`) and 8 (`tpgid`), which are indexes 2 and 5 respectively in
  the whitespace fields beginning at absolute field 3. If `tpgid > 0`, allow
  only when `pgrp == tpgid`; if `tpgid <= 0`, allow because no foreground
  terminal process group exists. Unreadable, truncated, malformed, non-numeric,
  or out-of-range stat data shall fail closed as a policy block with exit 1 and
  no real-Git execution.
- **REQ-GGUARD-054**: `commit --amend` shall be sudo-gated without inspecting
  ancestry: every actual amend option accepted by the pinned commit parser shall
  exit 1 for non-root users, while the verified root operator path may proceed
  through the normal commit contract checks. Parsing shall follow commit's
  option grammar and applicable `--`; prefixes or operands other than amend
  options shall not block. The decision shall not depend on branch state,
  upstream naming, remote-tracking freshness, detached-HEAD state, a subprocess,
  or network access.
- **REQ-GGUARD-055**: `revert` shall not be blocked based on whether a target is
  present on a remote-tracking ref. Revert is forward-only and shall pass to real
  Git with argv unchanged, including multiple targets, ranges, `--stdin`,
  `--no-commit`, and sequencer recovery operations. The guard shall not parse
  revert targets or spawn branch, verification, or ancestry subprocesses for
  this decision. Normal hook enforcement, environment sanitization, capability
  policy, and post-operation ownership reconciliation remain mandatory.
- **REQ-GGUARD-056**: `commit` author/attribution overrides shall be sudo-gated
  without inspecting repository state: every actual override option accepted by
  the pinned commit parser shall exit 1 for non-root users, while the verified
  root operator path may proceed through the normal commit contract checks. The
  option set shall cover explicit author and reset (`--author[=]`,
  `--reset-author`), author date (`--date[=]`), and the authorship-reusing forms
  `-C <commit>`/`--reuse-message[=]` and `-c <commit>`/`--reedit-message[=]`,
  distinguished byte-exactly from the global `-c`/`-C` options that precede the
  subcommand. Prefixes or operands other than these options shall not block.
  The guard-injected per-UID identity remains the only authorship a non-root
  commit may carry; cataloged identity and editor environment names that could
  override it shall be removed before real Git, per REQ-GGUARD-070. Merely
  reporting them is insufficient. The decision shall not depend on
  branch state, upstream naming, remote-tracking freshness, detached-HEAD
  state, a subprocess, or network access.

### 7. Protected Branch Rules

- **REQ-GGUARD-060**: `config/git_guard_protected_branches.yaml` shall be the
  sole authority for protected branch names and prefixes; prose shall not
  duplicate a partial branch list. Exact entries match complete branch names and
  prefix entries match branch names beginning with that prefix. Matching shall
  use explicit ASCII case folding as a conservative policy independent of Git's
  case-sensitive ref identity and shall be identical for root and non-root.
  Build-time validation shall reject empty, non-ASCII, non-canonical-lowercase,
  duplicate, or syntactically invalid exact/prefix entries; prefixes shall end
  in `/`. Branch discovery, detached HEAD, and no-repository outcomes remain
  governed by REQ-GGUARD-063.
- **REQ-GGUARD-061**: `pull` on a protected branch shall exit 1 for every user
  unless the final effective command-line mode guarantees no merge commit. Safe
  modes are effective fast-forward-only or rebase enabled through `-r`,
  `--rebase`, or a non-false rebase value accepted by the pinned Git parser.
  Pull options shall be interpreted in order with Git's last-wins behavior:
  `--rebase=false` and `--no-rebase` disable rebase, while a later `--ff` or
  `--no-ff` overrides an earlier `--ff-only`. The invocation is allowed when at
  least one final effective mode remains safe. Value-taking options, short
  clusters, accepted long-option abbreviations, and the applicable `--` shall
  follow pull's command grammar so option operands and post-separator data cannot
  create safety state. Repository configuration alone shall not satisfy this
  rule; the safe mode must be explicit in argv.
- **REQ-GGUARD-062**: On a protected branch, non-root `merge` shall exit 1
  unless its final effective command-line mode is fast-forward-only or it is an
  actual non-committing recovery operation `--abort` or `--quit`. Merge FF
  options shall use Git's ordered last-wins behavior: a later `--ff` or
  `--no-ff` overrides an earlier `--ff-only`, while a later `--ff-only` restores
  safe mode. `--continue` is not a safe recovery exception because it may create
  the pending merge commit. Value-taking options, accepted long-option
  abbreviations, and the applicable `--` shall follow merge's grammar so option
  values and post-separator operands cannot create safety state. Configuration
  alone shall not satisfy the explicit FF-only requirement. The verified root
  operator path may perform other merge modes.
- **REQ-GGUARD-064**: A direct `rebase` shall remain blocked for every user,
  including verified root, except for recovery flags already defined by
  REQ-GGUARD-020b. The single additional exception shall be the `rebase` child
  that real Git forks for an allowed `pull` in effective rebase mode. That child
  shall be authorized only when its parent process is the sealed real Git
  running a `pull` (identified by the parent's executable
  and command line, which only the guard can launch) and its argv contains the
  `--onto` signature Git always generates. No caller-settable environment
  variable or argument shall authorize a direct rebase, and a rebase without
  `--onto` shall not be authorized. This exception exists solely to prevent
  `git pull --rebase` from deadlocking on the guarded exec-path frontend when a
  branch has diverged.
- **REQ-GGUARD-183**: Non-root `stash` shall remain denied for every
  caller-issued verb (REQ-GGUARD-050), but the `stash create`/`stash apply`
  snapshot that a porcelain forks *internally* for an operation the guard
  already allowed shall be authorized. Real Git runs `git stash create`
  unconditionally when it performs a real (non-fast-forward) merge
  (`save_state` in `builtin/merge.c`), independent of `--autostash` and
  `merge.autostash`; `restore_state`/`apply_autostash` may later fork
  `git stash apply`, and `rebase`/`am` autostash likewise fork
  `git stash create`. Because the guard owns the exec-path frontend those
  children re-enter the guard and would otherwise deadlock the operation. The
  child shall be authorized only when its parent process is the sealed real Git
  running `merge`, `rebase`, `am`, or `pull` (identified by the parent's
  executable and command line, which only the guard can launch) and its own
  subcommand verb is `create` or `apply`. No caller-settable environment
  variable or argument shall authorize a `stash` invocation, and a
  caller-issued `git stash` (whose parent is a shell rather than a running porcelain)
  shall stay blocked. This mirrors the structural authorization of
  REQ-GGUARD-064.
- **REQ-GGUARD-184**: A direct `checkout -f` / `--force` and a direct `fetch`
  of a raw object ID shall remain blocked for every user, including verified
  root. The single additional exception shall be the child real Git forks while
  running an allowed `submodule` update. That child shall be authorized only
  when its immediate parent process is the sealed real Git running `submodule`
  or `submodule--helper` (identified by the parent's executable and command
  line, which only the guard can launch) and its argv is one of the two shapes
  Git generates for pinning a submodule: `checkout` with `-f` or `--force`,
  optional `-q` / `--quiet`, an optional leading `-C <dir>`, and exactly one
  positional that is a full hex object ID (40 or 64 characters); or `fetch`
  with an optional leading `-C <dir>` and exactly one refspec that is a full
  hex object ID, optional leading `+`, and no `:` destination. No other
  checkout form (`checkout -f .`, a pathspec, a second positional, `--`) and no
  other fetch form (empty side, object-ID destination, non-hex refspec) shall
  be authorized. No caller-settable environment variable or argument shall
  authorize a direct checkout or fetch. Recursive `submodule update` is covered
  because each nested update is itself sealed real Git running `submodule` or
  `submodule--helper`; only the immediate parent is consulted. This exception
  exists solely so a root `git submodule update --init --recursive` does not
  deadlock on the guarded exec-path frontend. It does not widen sudo-gated
  `checkout`, and it adds no audit event beyond the outer root `submodule`
  `event=allow` record (REQ-GGUARD-021a). This mirrors the structural
  authorization of REQ-GGUARD-064.
- **REQ-GGUARD-063**: Protected-branch classification shall use the same
  effective repository context as the eventual Git command, including every
  validated global repository selector. Repository resolution shall return a
  typed result distinguishing proven no-repository from operational failure;
  every resolver outcome other than resolved or proven no-repository shall block
  an affected protected-branch operation. In
  a resolved repository, the guard shall invoke verified real Git with fixed
  argv `symbolic-ref --quiet HEAD`, the sanitized environment, and a two-second
  timeout; a successful byte-exact `refs/heads/<name>` result supplies the branch
  name, including for unborn branches and linked worktrees. Proven detached HEAD
  and proven no-repository contexts shall skip protected-branch policy. Timeout,
  spawn/exec failure, malformed output, an unexpected symbolic-ref namespace,
  or any other discovery failure in a known repository shall fail closed as an
  exit-1 policy block with no execution of the requested command. One discovery
  result shall be reused by pull and merge policy and later repository handling.

### 8. Environment Variable Sanitisation

- **REQ-GGUARD-070**: `config/git_guard_environment.yaml` shall be the sole
  authority for child environments. The guard shall construct a new environment
  from cataloged allowed exact names and prefixes rather than subtracting known
  dangerous names from the inherited environment; unknown names shall be
  dropped for root and non-root. Cataloged editor and identity names may be
  inherited only when effective UID is zero; `AT_SECURE` shall not authorize
  them. Caller-supplied guard-owned names and prefixes, including all
  `GIT_CONFIG_*` and SSH-wrapper variables, shall always be discarded before one
  canonical guard value is injected. Policy-approved `--config-env` value
  carriers shall use a reserved otherwise-uninterpreted namespace and shall be
  inherited only when referenced by an accepted option. Every admitted name
  shall occur at most once; admitted values shall remain byte-exact and shall
  remain complete evidence whenever reported. One sanitizer shall serve policy helpers, the contract
  runner, and final real Git, with narrowly specified helper additions layered
  afterward. Every removed, replaced, or rejected inherited name shall produce
  a byte-exact evidence diagnostic; filtering shall never be silent. Caller
  copies of the guard-owned `WORKSPACE_GUARD_SESSION` marker shall always be
  discarded and the one canonical value injected into every child, so a guard
  invocation nested inside a guard-managed operation (for example a `git` call
  made by Git's own hooks, which Git gives the resolved identity and editor
  names) is distinguishable from a session-root caller. A nested invocation
  shall still remove those inherited names and still write byte-exact evidence
  for each to the audit sink, but shall not echo it to stderr or the controlling
  terminal; the session-root invocation owns the user-facing echo, so one commit
  cannot flood the caller through every nested `git` call. The build shall
  reject overlapping categories,
  duplicate names, unsafe prefixes, and attempts to allow known Git, loader,
  shell, pager, editor, credential, object-store, repository, or config-injection
  control variables outside their explicit guarded category.
- **REQ-GGUARD-071**: `config/git_guard_environment.yaml` shall be the sole
  authority for blocked hook-bypass environment names. Before any policy helper
  or requested Git execution, the guard shall inspect each cataloged name as
  bytes. Any occurrence with a non-empty value, including a non-UTF-8 value,
  shall produce an exit-1 policy block for root and non-root. Empty values shall
  not block, shall be omitted by REQ-GGUARD-070 sanitization, and shall produce a
  byte-exact evidence warning that explicitly preserves the empty value. Block
  reports and audit records shall include the variable name and exact value under
  reversible encoding; omission or masking is forbidden under REQ-GGUARD-093.
  Every catalog entry shall have non-empty blocked, empty
  allowed, root, evidence, and no-child-execution coverage. Each pinned hook-
  framework upgrade shall inventory newly introduced bypass controls before
  acceptance.
- **REQ-GGUARD-072**: `PATH` shall be an allowed exact variable in the
  authoritative environment catalog and shall be preserved byte-identically for
  root and non-root. If absent, it shall remain absent; the guard shall not
  synthesize or reset it. Every guard-owned executable used for final execution
  or a policy helper shall instead be selected through its fixed absolute path
  and verified under its applicable integrity contract. Git, hooks, contract
  scripts, and external Git helpers may use the preserved caller PATH for their
  intended child command resolution. PATH preservation does not authorize
  caller overrides of guard-owned executable paths.
- **REQ-GGUARD-073**: The authoritative environment catalog shall preserve
  caller `HOME`, `USER`, `LANG`, and `LANGUAGE` as allowed exact names and `LC_`
  as an allowed prefix. Present values, including empty and non-UTF-8 values,
  shall remain byte-identical; absent names shall remain absent. This locale
  scope does not include command/path-loading controls such as `LOCPATH` or
  `NLSPATH`. Policy helpers, the contract runner, and final Git shall receive the
  same preserved base values. The guard shall never use caller `HOME` or `USER`
  as identity or path authority: logs, trusted home, identity, keys, and policy
  paths shall be resolved from kernel credentials and the passwd database.
- **REQ-GGUARD-074**: At startup the guard shall take one immutable byte-oriented
  snapshot of the inherited environment and treat every entry as untrusted data.
  `secure_getenv()` shall not be used as a universal reader because it hides all
  values under `AT_SECURE` and would disable REQ-GGUARD-070 through 073. The
  snapshot may influence only catalog sanitization/preservation, bypass
  detection, validated config-value carriers, effective-root-only catalog
  entries, and cataloged guard diagnostics. It shall never supply authority for
  executable or policy paths, identity/home resolution, capabilities, integrity,
  repository classification, or security policy. `WORKSPACE_GUARD_TRACE` shall
  be a cataloged guard-diagnostic input: a non-empty value requests phase timing
  on stderr, the variable is not forwarded to children, and tracing shall report
  its configured phase evidence. `WORKSPACE_GUARD_SESSION` shall likewise be a
  cataloged guard-diagnostic marker: caller values are discarded, exactly one
  canonical value is injected into children, and no enforcement, capability,
  path, identity, or integrity decision may read it; it selects only the
  evidence sink for removed identity and editor names. Every policy helper's
  stderr and failure status
  shall be surfaced with reversible byte escaping rather than discarded,
  modified, or collapsed into an unreported substitute.

### 9. WORKSPACE-CI Contract Enforcement

- **REQ-GGUARD-080**: The compiled `contract_check` category shall contain
  exactly the top-level subcommands `commit` and `push`, matching the trusted
  runner's supported `WORKSPACE_GGUARD_CMD` values. Matching shall be exact and
  root shall receive no bypass. For each qualifying invocation, run the contract
  exactly once after static policy and effective-repository resolution but before
  capability loan or requested real-Git execution. Every other subcommand shall
  skip the contract runner. Commit-producing commands outside this category,
  including `cherry-pick` and `am`, remain subject to native hooks, environment
  policy, and reconciliation, and their resulting history must pass the contract
  before a later push. Additional contract commands require a prior explicit
  extension of the trusted script's command/content-state contract; the guard
  shall never pass an undocumented command value.
- **REQ-GGUARD-081**: Workspace membership shall be authorized only by a
  verified root-owned runtime registry of canonical absolute workspace roots at
  `/etc/workspace-guard/workspace-roots`. Before use, the guard shall verify its
  parent chain as root-owned and not group/other-writable and the registry as a
  no-follow regular file with `root:root`, exact mode `0644`, and the filesystem
  immutable flag; missing, unreadable, malformed, replaceable,
  or drifted registry state shall fail closed for contract-eligible commands.
  Using the single effective repository result from REQ-GGUARD-063, membership
  shall compare canonical path components: a repository is in scope when its
  canonical root equals or descends from a registered root. Lexical string
  prefixes shall not match; if registered roots overlap, the longest matching
  ancestor wins. Classification shall be byte-safe and identical for root and
  non-root. Agent-writable marker paths may be checked only as drift evidence;
  their creation, deletion, replacement, type, or contents shall never grant,
  remove, or redirect workspace membership, and any observed drift diagnostic
  shall not be swallowed.
- **REQ-GGUARD-082**: For exact `commit`, a repository outside every verified
  registered workspace shall skip contract enforcement without consulting
  mutable remote configuration. For exact `push`, an outside-workspace repository
  may skip only when its effective destination is successfully resolved and
  proven unrelated to the authoritative protected-remote catalog. A protected
  destination shall be blocked with exit 4 and a requirement to push from a
  registered workspace; an absent, malformed, ambiguous, failed, or otherwise
  indeterminate destination shall fail closed with exit 4. Destination resolution
  shall use push's validated command grammar and the same sanitized Git
  configuration as final execution, covering explicit URLs, named remotes, push
  URLs, default remote selection, and effective URL rewrites. Catalog matching
  shall compare canonical host and repository path/namespace components rather
  than host-only or substring matches. One typed destination result shall be
  reused by contract scope and later push policy, and every helper diagnostic
  shall be surfaced under REQ-GGUARD-113.
- **REQ-GGUARD-083**: For WORKSPACE workspace repos, the binary shall execute
  contract checks from the fixed absolute path
  `/opt/workspace-ci/lib/checks_quality.sh` through the narrowly scoped
  REQ-GGUARD-007 contract runner. It shall never prepend a workspace root,
  resolve a source checkout, or accept an override for this path. The binary
  shall invoke exactly executable/argv `["/bin/bash",
  "/opt/workspace-ci/lib/checks_quality.sh"]`, set cwd to the canonical effective
  repository root, and attach `/dev/null` to stdin. Immediately before spawn it
  shall verify `/bin/bash` under the installed shell-guard identity/integrity
  contract and verify the script plus trusted parent chain no-follow for expected
  type, root ownership, non-writability, exact mode, immutable state, and deployed
  content identity. The child shall receive no Git capability loan. Its
  environment shall be rebuilt from the shared sanitized snapshot after removing
  every caller `WORKSPACE_GGUARD_*` value, then exactly the REQ-GGUARD-084
  bindings shall be added. Stdout and stderr shall be drained concurrently and
  surfaced on success and failure without deadlock, truncation, masking, or
  silent loss, using bounded per-chunk memory. Timeout shall
  terminate and
  reap the complete contract process group. Spawn, pipe, output, wait, signal,
  timeout, integrity, and non-zero-exit failures shall retain distinct
  diagnostics and fail closed with exit 4. The binary shall NOT re-implement the
  contract logic: it delegates to the immutable WORKSPACE-CI artifact.
- **REQ-GGUARD-084**: After shared environment sanitization, the guard shall
  remove with byte-exact evidence diagnostics every caller-supplied
  `WORKSPACE_GGUARD_*` and legacy `AMI_GGUARD_*` entry, then insert exactly one
  each of these trusted bindings:
  - `WORKSPACE_GGUARD_CMD`: the exact compiled contract command, `commit` or
    `push` only;
  - `WORKSPACE_GGUARD_REPO_ROOT`: the canonical effective repository root from
    the single REQ-GGUARD-063 result;
  - `WORKSPACE_GGUARD_WORKSPACE_ROOT`: the exact verified registry root selected
    by REQ-GGUARD-081.
  Names shall be ASCII constants and path values shall remain raw Unix bytes
  without lossy conversion. Presence of spaces, newlines, non-UTF-8 bytes, or
  leading-hyphen path components shall not change argument or environment
  boundaries. The bindings shall use the same immutable identities as runner
  cwd, membership, locking, and policy and shall not be recomputed. Duplicate,
  missing, embedded-NUL construction, or inconsistent binding state shall fail
  closed with exit 4. The trusted script shall quote and consume every binding as
  data. No `AMI_GGUARD_*` compatibility alias shall be emitted or accepted.
- **REQ-GGUARD-085**: Contract stdout and stderr shall be streamed once as bytes
  during execution, preserving every byte and each stream's order without
  redaction. Non-UTF-8 output shall not be lossy-converted. A
  zero exit is `Passed`; every non-zero script exit is `Rejected` and shall make
  the guard exit 4 regardless of the script's numeric code. The child code shall
  remain diagnostic metadata. Signal, timeout, spawn, pipe/read/write, wait, and
  integrity failures are distinct typed outcomes and also map to exit 4. After
  any failure, the guard shall emit one concise status summary that does not
  duplicate already-streamed script output, deliver it through standard
  stderr/distinct-tty/audit block reporting. Script streams remain separately
  preserved evidence; the summary record holds one copy. No non-`Passed` outcome may execute the
  requested Git command, and no helper output or failure may be swallowed.
- **REQ-GGUARD-086**: Whenever REQ-GGUARD-080/082 requires a contract, any
  unavailable or untrusted runner deployment shall fail closed with exit 4 for
  root and non-root. This includes missing `/opt/workspace-ci`, missing script or
  `/bin/bash`, no-follow/type/owner/group/mode/parent-writability/immutable/content
  mismatch, permission or inspection error, and replacement/race detected before
  spawn. Verifier mechanics remain defined by REQ-GGUARD-083. The guard shall
  retain the distinct failure class, report the fixed affected path through
  stderr/distinct-tty/audit delivery with reversible evidence encoding,
  and never execute requested Git. It shall not skip, use a workspace source
  checkout, select an alternate runner, install/repair files, or perform network
  retrieval. When no contract is required, runner availability shall not be
  probed.

### 9A. Exempt-Project Registry

- **REQ-GGUARD-179**: An operator-owned exempt-project registry at the fixed
  absolute path `/etc/workspace-guard/exempt-projects.yaml` shall be the only
  authority that exempts an in-scope repository from the REQ-GGUARD-080 CI
  contract. The registry shall be a no-follow regular file owned `root:root`
  with every group and other write bit clear and exact mode `0644`, and its
  parent chain shall be root-owned and not group/other-writable, ending at `/`.
  The file shall be accepted only while it carries the filesystem immutable
  flag. Missing, unreadable, malformed, non-root-owned, writable, replaceable,
  symlinked, or immutable-flag-drifted registry state shall never grant an
  exemption; the guard shall fail closed to the normal contract path and shall
  surface the registry drift as a runtime warning under REQ-GGUARD-112. The
  registry shall contain a top-level `exemptions` list; every entry shall carry
  a canonical absolute `path`, a non-empty `reason`, and an `added_by` value.
  The guard shall read only the `path` scalars with a bounded, byte-oriented
  line scan and shall not add a runtime YAML parser to the privileged closure
  (REQ-GGUARD-122).
- **REQ-GGUARD-180**: For a contract-eligible invocation whose canonical
  effective repository root (REQ-GGUARD-063) equals, or descends by path
  components from, a `path` in the verified REQ-GGUARD-179 registry, the guard
  shall skip the consumer-hook integrity check, the deployed-artifact integrity
  check, and the REQ-GGUARD-083 contract runner, and shall proceed to requested
  Git. Lexical string prefixes shall not match. The exemption shall lift only
  the CI quality-contract and hook requirement: every other guard rule
  (destructive and sudo-gated command policy, dangerous config-key blocks,
  environment sanitisation, forward-only history, the `.git` ownership lock,
  and the REQ-GGUARD-082 outside-workspace protected-destination rule) shall
  remain in force. The exemption shall be evaluated before the `vendored`-tier
  anti-bypass check: an exempt path proceeds, while a path marked only
  `vendored` continues to block. Repositories matched by no entry shall be
  unaffected, and root's bypass surface shall remain unchanged.
- **REQ-GGUARD-181**: Every honored exemption shall append one authoritative
  audit record with `event=exempt`, using the REQ-GGUARD-090 sink and
  REQ-GGUARD-091 canonical encoding, carrying the canonical repository root and
  the matched registry path as reversible evidence. The record shall be written
  before requested Git runs; an append failure shall fail closed with the
  guard-unavailable class (REQ-GGUARD-103) and shall not execute requested Git.
  Registry mutations shall occur only through the sudo-gated
  `workspace-yaml-edit` editor (REQ-YE-301 schema validation, REQ-YE-800
  immutable-flag preservation) and shall be recorded by the REQ-YE-600 mutation
  audit. No unseal, ownership flip, timer, state file, or out-of-band write path
  shall be introduced (REQ-YE-402).

### 10. Audit Logging

- **REQ-GGUARD-090**: Every policy denial, including exit-1 blocks and exit-4
  contract rejection/unavailability, shall attempt one authoritative append only
  to `/var/lib/workspace-guard/audit/git-<real-uid>.log`; Git guard audit logs or
  mirrors shall never be created under a user-writable directory. The sink shall
  not live under `/var/log`, which is `root:syslog 0775` on Debian/Ubuntu and
  therefore group-writable. The fixed
  directory shall be verified through a trusted parent-chain directory fd as
  `root:root` exact mode `0750`, with group and other write denied, and every ancestor
  shall likewise be `root:root` with group and other write denied and no symlink. The decimal filename
  shall derive only from kernel real UID. The opened target shall be a no-follow
  regular file, `root:root`, exact mode `0600`, with no special bits; a newly
  created file shall be secured before use. The guard shall lock the file, append
  one fully encoded byte-exact evidence record, sync it, verify every operation, and then
  unlock/close it. Concurrent records shall not interleave. Open, verification,
  lock, write, sync, or close failure shall never allow requested Git and shall
  be surfaced through stderr and distinct tty rather than swallowed. Audit
  records shall use trusted real UID/passwd and byte-safe cwd/argv data, never
  environment HOME/USER or lossy conversion.
- **REQ-GGUARD-091**: Each audit event shall be one versioned canonical ASCII
  line with fixed-order pipe-delimited `name=value` fields:
  `v=1|ts=<RFC3339-Z>|event=<class>|exit=<decimal>|uid=<decimal>|cwd=<encoded>|argc=<decimal>|arg0=<encoded>|...|reason=<encoded>\n`.
  Required event classes include `block`, `contract-reject`,
  `contract-unavailable`, `audit-failure`, `sanitize`, and `exempt`. `sanitize`
  covers allowed invocations whose argv the guard rewrote under REQ-GGUARD-044:
  `exit=0`, with `subcommand`, `drops`, and indexed `dropK` fields carrying the
  exact removed tokens between the argv fields and the final `reason`. `exempt`
  covers a REQ-GGUARD-179/180 registry pass-through: `exit=0`, with the matched
  registry path and canonical repository root in the evidence fields. Runtime
  warnings are stderr-only
  under REQ-GGUARD-112 and shall not create audit records. Raw byte values shall
  be percent-encoded before insertion: preserve only the approved unreserved
  ASCII set and encode every `%`, `|`, `=`, space, CR/LF, control byte, and byte
  `>=0x7f` as uppercase `%HH`. Encoding is reversible framing and preserves every byte;
  decoding shall recover the exact original bytes.
  `argc` and contiguous indexed argument fields shall preserve boundaries and
  empty arguments; joined command strings are forbidden. Field names/order,
  event vocabulary, decimal grammar, and one final newline are fixed by schema
  version. Records shall never be truncated or split across appends. Writers and
  readers shall reject malformed escapes, duplicate/missing/out-of-order fields,
  `argc` mismatch, unknown required event classes, extra newlines, and unsupported
  versions. An `audit-failure` diagnostic shall not recursively attempt another
  audit append.
- **REQ-GGUARD-092**: Audit append shall return a typed error identifying its
  stage: parent verification, open/create, metadata verification, lock, encode,
  write, sync, unlock, or close. Any failure shall preserve the original policy
  result and exit class: exit-1 denials remain 1, exit-4 contract outcomes remain
  4, and requested Git shall never execute. The guard shall emit one separate
  non-recursive reversibly escaped diagnostic through stderr and distinct tty with
  the fixed audit path, failure stage, OS status where available, and confirmation
  that denial remains enforced. It shall not retry integrity failures, claim
  persistence without successful append and sync, or fall back to HOME, `/tmp`,
  workspace/caller paths, world-writable files, or any unverified alternate
  logger. Only interrupted syscalls may be safely retried. An `audit-failure`
  record may be persisted only through a separate already-verified authoritative
  channel; otherwise it remains a delivered diagnostic and is never stored as an audit event.
- **REQ-GGUARD-093**: The guard shall not redact, mask, omit, hash, or truncate
  caller input, environment evidence, helper output, reasons, or hints from any
  destination where another requirement requires that evidence to be delivered
  or persisted. This does not require duplicating separately streamed helper
  output inside a summary audit record. Inline credentials or tokens are
  prohibited agent behavior: agents shall use only sanctioned secret-store paths,
  and any violation shall remain complete forensic evidence. Terminal output
  shall use reversible escaping for unsafe bytes; audit values shall use the
  reversible REQ-GGUARD-091 percent encoding. Decoding shall reproduce the exact
  original bytes and argument boundaries. Encoding is never a secrecy control.

### 11. Exit Codes

- **REQ-GGUARD-100**: Policy allowance shall preserve real Git's process outcome
  and never force success. After required relock/reconciliation, normal Git exit `0`
  shall produce guard exit `0`, every other normal Git exit shall preserve the
  exact code, and signal termination shall terminate the guard with the same
  signal so callers observe signaled status rather than a synthetic normal exit.
  Because the guard forks and waits to perform post-exec policy work, the outcome
  is propagated after `wait`. Returning it “via exec” is impossible. A documented post-exec
  invariant/reconciliation failure may override Git's outcome with `EX_IOERR`
  (`74`) after reporting that Git's operation already stands. Fork, capability-
  loan, exec, wait, and other supervision failures shall use their typed guard
  error/exit class and shall never masquerade as Git status or an exit-1 policy
  block. Ordinary Git failure shall produce no guard block audit record and Git
  stdout/stderr shall remain byte-exact.
- **REQ-GGUARD-101**: Exit **1** shall mean a typed guard policy denial with no
  more specific exit class, including unconditional/partial command policy,
  sudo-gated denial, dangerous or sudo-gated config keys, hook-bypass environment
  attempts, protected-branch rules, background-push policy, sealed-repository
  policy, and other command/repository safety rules. Before exit, emit exactly
  one complete block report to stderr and a distinct tty under REQ-GGUARD-021 and
  attempt exactly one authoritative `event=block|exit=1` audit append under
  REQ-GGUARD-090..093. Report or audit failure shall be surfaced but shall not
  change exit 1, and requested Git shall never execute. Argument validation
  remains exit 2, privilege/integrity/supervision failures remain exit 3, and
  contract outcomes remain exit 4. A real Git exit 1 is propagated under
  REQ-GGUARD-100 without a guard block report or block audit event; exit code
  alone shall not classify an outcome as policy denial.
- **REQ-GGUARD-102**: Exit **2** shall be reserved for typed, caller-caused
  invocation validation failures that prevent safe or reliable policy
  classification: internal/test argv containing NUL, missing operands for
  recognized value-taking global options when discovery becomes indeterminate,
  unknown leading options whose unknown arity prevents reliable subcommand
  identification, malformed/uninspectable safety-critical config keys under
  REQ-GGUARD-041, and failed byte-exact argv-to-`CString` construction. Arbitrary
  non-UTF-8 argv remains valid unless the specific inspected field has an
  explicit ASCII requirement. Terminal queries and no-subcommand invocations are
  valid passthroughs. Reliably classifiable malformed command-specific syntax
  shall reach real Git unchanged; Git remains syntax authority, and Git's own
  exit 2 is propagated under REQ-GGUARD-100 without a guard validation report.
  Unexpected internal, privilege, integrity, exec, or supervision failures shall
  use exit 3, never exit 2 or policy exit 1. Validation diagnostics shall be
  stable, reversibly escaped, and shall never substitute, omit, or alter argv.
- **REQ-GGUARD-103**: Exit **3** when capability-mode or root-only privilege
  verification fails, when the real Git binary cannot be found or verified, or
  when the guard cannot safely establish/supervise execution. This typed
  guard-unavailable class includes missing/untrusted/malformed/unknown deployment
  class; capability absence or capability inspection/promotion/loan failure;
  invalid `NoNewPrivileges` state or inspection failure; root-only effective UID
  failure; REQ-GGUARD-006 real-Git identity/integrity failure; required resource-
  limit setup failure; fork, exec, wait, or signal-propagation failure; and other
  internal failures not assigned to validation, policy, contract, audit-delivery,
  or reconciliation classes. The diagnostic shall preserve stage, cause, and OS
  status as reversible forensic evidence. Inspection errors shall never be
  interpreted as acceptable state; only safely retryable `EINTR` conditions may
  be retried. Pre-exec failures shall execute no requested Git. A post-start
  supervision failure shall state whether Git's outcome or mutation is unknown
  or may already stand. Exit 3 shall not emit an exit-1 policy-block event.
  Real Git's own normal exit 3 remains an ordinary outcome propagated under
  REQ-GGUARD-100 without a guard-unavailable diagnostic. Reconciliation drift
  retains its explicit `EX_IOERR` 74 override.
- **REQ-GGUARD-104**: Exit **4** for every non-success outcome whenever an exact
  `commit` or `push` requires the WORKSPACE-CI contract. Typed outcomes shall
  distinguish `ContractRejected { child_code }`, `ContractUnavailable { stage,
  cause, os_status }`, and `ContractRequiredOutsideWorkspace { destination }`.
  This class includes a normal non-zero runner exit; protected or indeterminate
  outside-workspace push destination; unavailable workspace membership,
  effective-repository, destination, hook, deployment, binding, runner, pipe,
  output, wait, signal, timeout, integrity, or cleanup state; and every other
  inability to verify or complete the required contract. Root has no bypass.
  Inspection or helper failure shall never be interpreted as an empty result or
  a successful check.
  Only a fully verified `Passed` outcome may continue to requested Git; every
  exit-4 guard outcome shall state its exact class, preserve complete reversible
  evidence, emit one concise stderr/distinct-tty report, and attempt one
  authoritative `contract-reject` or `contract-unavailable` audit append.
  Separately streamed runner output shall appear exactly once in the summary.
  Report or audit failure shall be surfaced without changing exit 4. Earlier
  typed policy, validation, or guard-unavailable outcomes retain exits 1, 2, or
  3. Real Git's own normal exit 4 is propagated under REQ-GGUARD-100 without a
  contract report or contract audit event; exit code alone shall not classify an
  outcome as a contract failure.

### 12. Error Output

- **REQ-GGUARD-110**: One shared byte-safe delivery primitive shall handle every
  guard-enforced failure report: exit-1 policy denials, exit-2 invocation
  validation, exit-3 guard-unavailable outcomes, exit-4 contract summaries, and
  non-recursive audit-delivery failure diagnostics. It shall construct one
  immutable reversibly escaped payload, attempt a complete checked stderr write,
  and then follow REQ-GGUARD-021's terminal/session-identity rule for a distinct
  controlling-terminal copy. `/dev/tty` shall be opened close-on-exec. Partial
  writes shall be completed; only valid interrupted operations may be retried.
  Expected absence of a controlling terminal is not an error. Unexpected open,
  identity, or write failures shall be typed and surfaced through any surviving
  destination without recursion, changing the original exit class, or changing
  the execution decision. Separately streamed contract output, stderr-only
  warnings under REQ-GGUARD-112, and ordinary real Git output/outcomes shall not
  enter this dual-destination failure-report path.
- **REQ-GGUARD-111** *(amended 2027-01-01: readable visible report)*: The visible
  policy block message shall be plain, labelled text in the SPEC-GIT-GUARD
  section 4.1 layout: the command and timestamp, one `Reason:` line, one or more
  `Instead:` lines, and an `Operator only:` line when a root-only route exists.
  It shall not use the percent-encoded grammar. Every character outside
  printable ASCII, including newline, carriage return, and escape, shall be
  written as a visible escape, so caller text cannot forge a report line or
  control the terminal. Joined argv is permitted in this visible text only;
  the audit record remains the byte-exact evidence under REQ-GGUARD-091.
  The visible and audit output shall use the same reason and timestamp.
  The reason shall identify the matched policy/form under the established
  first-block-wins precedence and say why it is denied. The hint shall come from
  that policy rather than caller-controlled text. It shall name at least one next
  step and shall not recommend an action blocked in the same context; conditional
  alternatives shall state their condition. Agent steps shall not mention `sudo`;
  a root-only route appears only on the operator line. Every blocked and
  sudo-gated subcommand shall have its own guidance. Tests shall enforce that
  coverage and shall run every suggested Git command through the policy engine.
  A hint is evidence only and shall never be executed or interpreted as shell
  syntax.
- **REQ-GGUARD-112**: Runtime warnings are limited to the typed catalog in the
  specification: filtered environment entries, empty hook-bypass entries,
  inspected legacy workspace-marker drift, reconcile symlink skips, and
  protected hook/registry ownership or immutable-state drift. Each warning shall
  use the exact one-line ASCII grammar
  `WARNING: ts=<RFC3339-UTC-Z>|kind=<catalog-token>|fieldc=<decimal>|field0=<encoded>|...|fieldN=<encoded>\n`.
  The typed warning variant fixes field count/order; dynamic fields use
  REQ-GGUARD-091 uppercase `%HH` encoding and preserve exact bytes without lossy
  path/environment conversion, masking, or truncation. One event produces one
  complete checked stderr write and no `/dev/tty`, audit, or `BLOCKED:` output.
  Each inherited environment entry shall produce at most one warning: the empty
  hook-bypass variant supersedes the generic filtered-environment variant.
  The warning condition remains non-blocking when delivery succeeds. A partial
  or failed stderr write shall not be ignored: before Git starts it becomes typed
  exit-3 `GuardUnavailable { stage=warning-stderr, ... }` and executes no Git;
  after Git starts it becomes exit 3 and states that Git's operation may already
  stand. The resulting guard-unavailable report follows
  REQ-GGUARD-110; the warning class does not apply. Expected trace output, helper stderr, contract streams,
  validation/integrity/audit failures, and installer diagnostics retain their
  own classes. A background-push detection failure is not a warning;
  REQ-GGUARD-053 requires an exit-1 fail-closed block.
- **REQ-GGUARD-113**: An ordinary allowed invocation with no guard diagnostic
  condition shall add no guard output to real Git's output. Guard-generated
  diagnostics shall use stderr, plus a distinct tty only where another
  requirement mandates it; the guard shall never emit its own text to stdout.
  Real Git shall inherit the caller's stdout/stderr unchanged and shall never be
  piped, decoded, escaped, buffered, prefixed, merged, reordered, or duplicated
  by the guard. Stdout may therefore contain only real Git bytes or separately
  streamed WORKSPACE-CI stdout. Successful policy-helper stdout is internal
  typed protocol; helper stderr on success or failure shall be incrementally
  surfaced as canonical reversible `HELPER-STDERR` chunks with helper identity,
  contiguous sequence, final marker, and byte-exact payload. Trace enablement
  shall be computed once from the immutable startup snapshot and requires a
  non-empty `WORKSPACE_GUARD_TRACE`; canonical start/end records use static phase
  tokens, stderr only, and disclose no caller/policy values. Pre-Git warnings,
  trace, and helper diagnostics shall complete before requested Git starts;
  contract streams precede Git and a contract-failure summary follows its
  streams; post-Git trace/reconcile diagnostics occur only after Git is reaped.
  Per-stream byte order shall be preserved, without promising total ordering
  between stdout and stderr. Required diagnostics shall never be swallowed,
  replaced with empty output, masked, or lossily converted. Pre-Git trace/helper
  diagnostic delivery failure is typed guard-unavailable exit 3 and executes no
  Git; post-Git diagnostic delivery failure exits 3 and states that mutation may
  already stand, subject to reconciliation exit-74 precedence. Contract stream
  failure remains exit 4, enforced-report delivery preserves its original class
  under REQ-GGUARD-110, and real Git output/write failures remain Git outcomes.

### 13. Security Hardening (Rust-Specific)

- **REQ-GGUARD-120**: Hardening shall be a verified property of the exact
  privileged `workspace-guard` ELF. An assumed Cargo setting is insufficient. The release and
  development profiles shall use `panic = "abort"` and
  `overflow-checks = true`; release shall additionally use `opt-level = "z"`,
  `lto = true`, `codegen-units = 1`, and `strip = true`. The pinned
  `x86_64-unknown-linux-musl` release artifact shall be static PIE, have a
  `GNU_RELRO` segment covering writable relocation state, have a non-executable
  `GNU_STACK`, use stack protection, and contain no ELF interpreter or dynamic
  dependencies. Full-RELRO linker semantics shall include immediate binding when
  a dynamic target is explicitly specified by a future requirement; no dynamic
  substitute is currently permitted. The build shall use committed trusted target/
  linker flags and a pinned toolchain, reject inherited compiler/linker overrides,
  and fail closed if the toolchain cannot produce or the verifier cannot prove
  every required property. Verification shall inspect the built artifact, record
  its digest, copy/install those exact bytes, reverify the installed inode before
  applying file capabilities, and confirm its digest matches. The guard uses file
  capabilities and is not an SUID binary.
- **REQ-GGUARD-121**: Production unsafe Rust shall be confined to one reviewed
  `linux_ffi` module exposing safe or explicitly unsafe narrow wrappers for
  exactly four irreducible Linux operations: `libc::getauxval(AT_SECURE)`,
  `libc::fork`, `libc::_exit`, and `libc::ioctl(FS_IOC_GETFLAGS)`. The crate shall
  deny unsafe code everywhere except that module. Each unsafe block shall have an
  adjacent `// SAFETY:` contract covering pointer validity, lifetime/alignment,
  accepted values, return/error handling, and post-fork restrictions where
  applicable. `geteuid`, `PR_GET_NO_NEW_PRIVS`, no-follow ownership changes,
  writes, exec, wait, signals, and resource operations shall use safe `nix` or
  standard-library wrappers; no-follow ownership shall use
  `fchownat` with the no-follow flag rather than `lchown`. A pre-fork close-on-exec
  status pipe shall let the child report typed setup/exec failure to the parent
  using a safe allocation-free write wrapper; the child shall not format or emit
  user diagnostics. Between fork and exec/_exit, only an audited fixed set of
  allocation-free, lock-free, async-signal-safe operations over prebuilt storage
  is permitted. Build gates shall reject new `unsafe` blocks/functions/traits,
  inline assembly, direct libc calls, or unapproved post-fork calls outside the
  allow-list. Dedicated tests may retain raw `fork`/`_exit` only in one exact
  allow-listed test module with equivalent safety contracts; all other tests use
  safe wrappers.
- **REQ-GGUARD-122**: The privileged `workspace-guard` binary shall live in its
  own Cargo package so unrelated shell, binary, SSH, and YAML-editor dependencies
  cannot enter its closure. It shall have no local/path/Git dependency. Its only
  direct runtime dependencies are `libc = "0.2"` for REQ-GGUARD-121's four-call
  boundary; `nix = "0.29"` with `default-features = false` and only the reviewed
  `user`, `process`, `signal`, `resource`, and `fs` features; and `caps = "0.5"`
  optional only for capability mode. Root-only mode shall contain no `caps`;
  capability mode shall contain exactly one locked approved `caps` version; the
  two modes are mutually exclusive. No runtime dependency may provide network
  I/O, file watching, dynamic loading, CLI parsing, serialization, regex, hashing,
  or plugin facilities. Argument parsing remains manual `OsStr`/`OsString` code.
  The policy compiler may directly build-depend only on locked `serde`,
  `noyalib` (pure Rust, `#![forbid(unsafe_code)]`, reached through its
  `compat::serde_yaml` module), and `regex` with exact reviewed features; their
  normal/build/proc-macro transitive closure, including `serde_derive`, shall be
  a separately versioned allow-list. Builds shall use Cargo resolver 2,
  exact package/binary/feature/target selection, and
  `--locked --frozen --offline` against a trusted checksum-verified source store.
  Git dependencies, alternate registries, unapproved path dependencies, duplicate
  crate versions, unexpected build scripts/proc macros, source/checksum changes,
  feature unification/drift, and closure differences shall fail before code
  execution. Third-party build scripts/proc macros shall run without root,
  network, or write access outside the isolated build/target directory; root
  shall only verify and install the resulting artifact. The final static ELF
  shall retain no dynamic dependency. Build gates shall compare Cargo metadata/
  tree output for normal, build, and proc-macro edges against both deployment
  feature closures and bind the accepted closure manifest to the artifact digest.
- **REQ-GGUARD-123**: No blanket UTF-8 validation shall be applied to caller
  argv, Unix paths, refs, remotes, environment values, or helper evidence. They
  shall remain `OsStr`/`OsString` or byte slices from the immutable snapshot
  through policy, helper binding, diagnostics/audit, and final execution. Policy
  syntax shall be recognized by direct comparison with compiled ASCII byte
  constants. Only a field whose requirement defines an ASCII grammar may reject
  non-ASCII bytes; config keys do so under REQ-GGUARD-041, while config values,
  option operands, pathspecs, refs, paths, and post-`--` data remain opaque bytes.
  An unknown leading byte option exits 2 only when its unknown arity prevents
  reliable classification. A non-ASCII subcommand candidate that matches no
  exact compiled command shall follow REQ-GGUARD-013 capless passthrough. ASCII
  option prefixes whose policy applies independently of an opaque value shall
  still be recognized without decoding that value. Parsing shall never map
  failed UTF-8 to empty/non-matching text, trim or normalize forwarded bytes, or
  use lossy conversion for a security, containment, execution, or evidence
  decision. Original accepted argv order/count/empty arguments and bytes,
  including `argv[0]`, shall reach real Git unchanged; the fixed executable path
  passed separately to `execve` does not replace `argv[0]`. `CString` creation shall consume exact bytes once before fork and
  remain fallible: caller argv conversion failure is typed exit 2; failure of a
  guard-constructed argument, environment entry, helper binding, or path is typed
  exit 3. Substitution, replacement characters, truncation, omission, silent
  `filter_map`, or reordered reconstruction are forbidden. Helper protocol fields
  may become `String` only after their exact grammar validates the complete byte
  sequence; opaque helper stdout/stderr remains byte evidence. Terminal output
  and audit records use reversible framing and shall decode to the original bytes.
- **REQ-GGUARD-124**: The binary shall set its own `RLIMIT_NOFILE` to a bounded, policy-defined limit (`config/git_guard_resource_limits.yaml`, compiled in at build time; currently 65536 - history: 256, then 4096, then 65536, each raise on EMFILE evidence from legitimate hook/build chains) and `RLIMIT_CORE` to 0 (no core dumps) before exec-ing real git, to limit blast radius.
- **REQ-GGUARD-125**: The binary shall open exactly `/dev/tty`, `/proc/self/stat`, and the real git binary before exec-ing; every other descriptor shall remain closed.

### 14. Performance

- **REQ-GGUARD-130**: Non-commit/non-push invocations shall complete guard logic in under 5ms (excluding real git execution).
- **REQ-GGUARD-131**: The binary shall NOT spawn any subprocess for argument parsing or decision logic, except for:
  - fixed repository resolution and `symbolic-ref --quiet HEAD` helpers for
    REQ-GGUARD-063
  - fixed WORKSPACE-CI contract check script (REQ-GGUARD-083)
- **REQ-GGUARD-132**: Permitted repository-discovery subprocesses shall have a
  timeout of 2 seconds. Their command-specific requirements define
  timeout handling; static destructive and sudo-gated decisions shall never be
  skipped because of a subprocess failure.

### 15. Deployment and Installation

- **REQ-GGUARD-140**: The git guard shall be installed by `make deploy-guard` (REQ-SHG-610, sealed release tree): not by `make install`. `make install` shall NOT touch the git binary or git guard. `make install-guard`, `make install-guard-host-exec` and `make reconcile-guard-host-exec` shall hard-fail and name `deploy-guard`.
- **REQ-GGUARD-141**: The git-guard installer run by `make deploy-guard` shall inform the user **before** any git-related changes are made, including: that the existing system git will be relocated, that a file-capability guard binary will be installed at `/usr/bin/git`, and that the real git will be restricted to mode 0700 root:root.
- **REQ-GGUARD-142**: The installation flow shall build the isolated
  `git-guard/Cargo.toml` package as an unprivileged build identity using the exact
  package/binary/target/mode selection and `--locked --frozen --offline` contract
  in REQ-GGUARD-120/122 before root verifies and installs it.
- **REQ-GGUARD-143**: Before relocating the real git, the script shall verify that: (a) the Rust binary compiled successfully, (b) the compiled binary is a valid ELF executable, and (c) `/usr/bin/git` exists and is the system git.
- **REQ-GGUARD-144**: The script shall relocate the real git binary as follows:
  1. Copy `/usr/bin/git` to `/usr/bin/git.original`
  2. Set ownership: `chown root:root /usr/bin/git.original`
  3. Set permissions: `chmod 0700 /usr/bin/git.original`
  4. Verify the copy matches the original via checksum comparison
- **REQ-GGUARD-145**: The script shall install the guard binary as follows:
  1. Copy the built binary to `/usr/bin/git`
  2. Set ownership: `chown root:root /usr/bin/git`
  3. Set permissions: `chmod 0755 /usr/bin/git`
  4. Set file capabilities: `setcap cap_setpcap,cap_chown,cap_dac_override,cap_fowner=ep /usr/bin/git` (host-exec only)
- **REQ-GGUARD-146**: After installation, the script shall verify correctness by:
  1. Confirming `/usr/bin/git` has correct mode and owner
  2. Confirming `/usr/bin/git.original` has mode 0700 and owner root:root
  3. Running `git --version` as the current user and confirming it succeeds
  4. Running `git reset --hard` as the current user and confirming it is blocked
- **REQ-GGUARD-147**: If any step of the installation fails, the script shall attempt to restore the original state: copy `/usr/bin/git.original` back to `/usr/bin/git` and set permissions to 0755. A clear error message shall be displayed.
- **REQ-GGUARD-148**: `make deploy-guard` shall be idempotent for the host-exec class: it reconciles drift when `deployment-class` is `host-exec` or missing after legacy uninstall, including stale guard binary hash, stale `git-ssh-wrapper` or `agent-git-identity` hash, wrong file caps on `/usr/bin/git` or `git-ssh-wrapper`, pam artifacts, missing `dpkg-divert` (for `/usr/bin/git` or `/usr/lib/git-core/git`), a missing or incorrect `/usr/lib/git-core/git` guard symlink, apt hook, or immutable flags. Drift detection shall read `/usr/lib/workspace-guard/deployment-class` only (not infer from CapAmb or pam state). Functional verify shall use `runuser`; `su -` is forbidden. The script shall skip re-installation only when **fully healthy**. `make deploy-guard` sets `GUARD_FORCE_RECONCILE=1` and shall always reconcile.
- **REQ-GGUARD-149**: An uninstall procedure shall be available via `make uninstall-guard` which:
  1. Removes `/usr/bin/git` (the guard)
  2. Restores `/usr/bin/git.original` to `/usr/bin/git` with mode 0755
  3. Restores the dpkg diversion (removes it, returning `/usr/bin/git` to dpkg control)
  4. Removes the `/usr/lib/git-core/git` guard symlink and removes its `dpkg-divert`, restoring the real exec-path binary
  5. Removes git-install artifacts (`deployment-class`, `git-ssh-wrapper`, apt hook) but **preserves** host-provision state (`host-provision.ok`, `ssh-keys/`, `agent-git-identity`)
  6. Confirms `git --version` works
- **REQ-GGUARD-150**: The installation script shall configure a `dpkg-divert` for `/usr/bin/git` to prevent the `git` apt package from overwriting the guard binary during `apt install git` or `apt upgrade`. The diversion shall redirect `/usr/bin/git` → `/usr/bin/git.distrib`. The script shall additionally divert `/usr/lib/git-core/git` → `/usr/lib/git-core/git.distrib` (mode 0700 root:root) and symlink `/usr/lib/git-core/git` → `/usr/bin/git`: git prefixes its exec path to `PATH` when spawning hooks and child processes, so the hook-side `git` resolves to the exec-path name ahead of `/usr/bin/git`, and that path must resolve to the guard. The prior inheritable-only `setcap` on the real exec-path binary shall not be used; capability delivery happens on the guard at `/usr/bin/git`.
- **REQ-GGUARD-159**: When invoked through a multi-call helper name (`argv[0]` basename `git-<cmd>`, reached via the `/usr/lib/git-core/git-*` symlinks), the binary shall normalise the invocation to the `git <cmd>` dispatcher form before policy evaluation and execution, so the same rules apply as the `/usr/bin/git` path and real git resolves the helper identically. The original invocation bytes shall remain the basis of the audit/block record.
- **REQ-GGUARD-151**: The installation script shall remove the older bash wrapper at `.boot-linux/bin/git` to prevent PATH-based bypass. If `.boot-linux/bin/git` exists, it shall be removed during guard installation.
- **REQ-GGUARD-152**: If the guard detects that `/usr/bin/git` has been replaced (e.g., by a manual override or failed divert), the guard binary shall refuse to `execve()` real git if the inode of `/usr/bin/git` does not match its own. This prevents a scenario where an attacker replaces the capability-enabled guard binary at the filesystem level.
- **REQ-GGUARD-153**: The installation script shall register an apt post-invoke hook (`/etc/apt/apt.conf.d/99workspace-guard`) that detects when the `git` package is installed, upgraded, or removed, and emits a warning directing the user to re-run `make deploy-guard`. The hook shall NOT reinstall the guard on its own; it only warns.
- **REQ-GGUARD-154**: The installation script shall detect and warn about alternative git installations (`snap`, `flatpak`, `nix`, `/usr/local/bin/git`). The user shall be informed that these provide alternate paths to git that bypass the guard. This is informational only: the guard does not attempt to disable them.
- **REQ-GGUARD-182**: `make deploy-guard` shall idempotently
  provision the exempt-project registry required by REQ-GGUARD-179: create
  `/etc/workspace-guard/` as `root:root` exact mode `0755` if absent, and create
  `/etc/workspace-guard/exempt-projects.yaml` as `root:root` exact mode `0644`,
  carrying the filesystem immutable flag and a valid empty document
  (`version: 1`, `exemptions: []`) if absent. An existing registry shall be
  preserved byte-for-byte and only re-verified. After creation or repair the
  installer shall verify owner, group, mode, non-writability, and the immutable
  flag, and shall fail loudly if any invariant is unmet. `make
  check-guard-host-exec` shall report registry owner/mode/immutable drift
  read-only, without modifying the registry or requested Git state.

### 15A. Root-Only Mode

- **REQ-GGUARD-155**: When built with `--features root-only`, the guard shall skip the `CAP_DAC_OVERRIDE` capability check and instead verify `geteuid() == 0`.
- **REQ-GGUARD-156**: Root-only mode shall print a notice to stderr on every invocation, documenting that it is a soft barrier. The notice shall NOT reveal the bypass mechanism.
- **REQ-GGUARD-157**: Root-only mode shall apply the same 17-rule policy engine, environment sanitization, and audit logging as capability mode.
- **REQ-GGUARD-158**: Root-only mode shall NOT attempt `setcap`, `chattr +i`, or `dpkg-divert` during installation. Root-only installation is explicitly copy + symlink; the bootstrap script does not probe for capability tooling in this mode.

### 16. Rust Project Structure

- **REQ-GGUARD-170**: The privileged Git guard shall reside in the isolated
  standalone package required by REQ-GGUARD-122:
  ```text
  projects/WORKSPACE-GUARD/
  ├── Cargo.toml                    # workspace: non-privileged tools only
  ├── build.rs                      # shell/binary/git-ssh config codegen
  ├── src/                          # non-privileged package
  │   ├── shell_guard/main.rs       # bin root; fd.rs, report.rs, tests.rs
  │   ├── binary_guard/main.rs      # bin root; policy_types.rs, tests.rs
  │   ├── yaml_edit/main.rs         # bin root; engine, schema, splice, ...
  │   └── git_ssh.rs                # bin root
  └── git-guard/                    # standalone; outside the workspace member set
      ├── Cargo.toml
      ├── Cargo.lock
      ├── dependency-closure.json
      ├── build.rs
      ├── .cargo/config.toml
      ├── src/
      │   ├── main.rs
      │   ├── linux_ffi.rs
      │   ├── args.rs  block.rs  sanitize.rs
      │   ├── exec.rs  gitdir.rs  sealed_repo.rs  reconcile.rs
      │   ├── remote.rs  fetch.rs  vendored.rs
      │   ├── exempt/            # exempt-project registry (REQ-GGUARD-179)
      │   │   ├── mod.rs
      │   │   └── tests.rs
      │   ├── agent_identity.rs  ci_integrity.rs  ci_hook_identity.rs
      │   ├── config_keys.rs  child.rs  log.rs  wsroot.rs
      │   └── *_tests.rs            # unit tests colocated with their module
      └── tests/
          └── integration_test.rs
  ```

  The non-privileged bins (`workspace-shell-guard`, `workspace-binary-guard`,
  `workspace-yaml-edit`, `workspace-git-ssh`) remain in the top-level package;
  each bin root keeps its YAML/config codegen in the top-level `build.rs` and
  groups its submodules under a directory named for that bin root. The
  privileged Git guard's config codegen moves to `git-guard/build.rs`, and no
  top-level module enters the Git guard's dependency closure.
- **REQ-GGUARD-171**: `git-guard/Cargo.toml` shall specify edition `2021`; release
  `panic = "abort"`, `overflow-checks = true`, `opt-level = "z"`, `lto = true`,
  `codegen-units = 1`, and `strip = true`; and development
  `panic = "abort"`, `overflow-checks = true`. Target/linker hardening that Cargo
  profiles cannot express shall live in committed trusted build configuration
  and remain subject to REQ-GGUARD-120 final-ELF verification.
- **REQ-GGUARD-172**: The isolated Git-guard package's direct runtime and build
  dependencies, resolved feature closures, source/checksum identities, and
  forbidden dependency forms shall exactly follow REQ-GGUARD-122. The broader
  workspace may contain dependencies required by other packages, but they shall
  not appear in the Git guard's normal dependency closure or final ELF.
- **REQ-GGUARD-173**: The `Cargo.toml` shall define the following feature flags:
  - `capability-mode` (default): enables `caps` dependency, cap checks
  - `root-only`: skips cap checks, verifies `geteuid() == 0`
  The build shall reject both features together and reject neither feature.

### 17. Guard-Mediated Policy-File Locking (no operator `chattr` cycle)

Motivation (incident 2026-07-28): the `chattr +i` invariant on policy
files is a point-in-time state applied by root-run locking processes
(`install-hooks-recursive`, `workspace-yaml-edit`, one-off scripts).
Any window without the flag (fresh clone, intentional unseal, failed
`git stash pop`) is silently exploitable: root ownership alone does
not protect a file whose parent directory is agent-owned, because
unlink+recreate needs only directory write permission. Git operations
and tampering are the same syscalls; only the actor differs. The
guard is the one trusted channel through which git runs privileged
(cap loan, REQ-GGUARD-15x), so the lock lifecycle belongs inside the
guard. Operator discipline alone is insufficient.

- **REQ-GGUARD-174**: Policy files and their directories shall be
  root-owned: `config/` in guarded repos `root:root 0755`, tracked
  policy files `root:root 0644`. For git-tracked policy files this
  ownership+dir-control REPLACES `chattr +i`; immutability is no
  longer part of the tracked-file invariant.
- **REQ-GGUARD-175**: Git invoked through the guard wrapper shall be
  able to write root-owned worktree paths (pull, merge, checkout,
  switch, restore, rebase, cherry-pick, revert, apply, am, submodule
  update, stash) via the existing capability loan, with NO unseal/reseal
  step and no operator action.
- **REQ-GGUARD-176**: After any mutating porcelain exits, the guard
  shall reconcile the policy manifest (union of WORKSPACE-CI
  `config/exemption_files.yaml`, the compiled locked-path globs, and the
  declared policy directories of REQ-GGUARD-238): re-assert `root:root` and
  mode `0644` (regular files) via its
  own `cap_chown`/`cap_fowner` (never loaned onward), never following
  symlinks (`AT_SYMLINK_NOFOLLOW`; symlink entries are skipped with a typed
  `reconcile-symlink-skipped` REQ-GGUARD-112 warning). Rationale: git's
  unlink+recreate creates agent-owned
  inodes; reconcile restores the invariant in the same guard
  invocation. Reconcile failure shall exit nonzero with a stderr
  diagnostic but shall NOT roll back the completed git operation.
- **REQ-GGUARD-177**: Fail-closed provenance backstop: `build.rs`
  shall refuse to compile guard policy configs not owned by uid 0,
  and CI consumers shall keep validating uid-0 ownership (already
  deployed for exemption files). A missed reconcile shall halt the
  pipeline, never silently pass.
- **REQ-GGUARD-178**: `chattr +i` shall be retained ONLY for
  the `.git/hooks` directory and its installed hook stages (untracked,
  auto-executed), the tier registries
  (`ci/config/project_enforcement.yaml`,
  `workspace/config/project_enforcement.yaml`), and the exempt-project registry
  (`/etc/workspace-guard/exempt-projects.yaml`, REQ-GGUARD-179): paths that never
  change via `git pull`. Git's own `*.sample` templates are excluded: every
  `git init` and `clone` copies them from `/usr/share/git-core/templates/hooks/`,
  and Git dispatches hooks by exact stage name, so a `.sample` file is never
  executed and sealing it would protect nothing. The guard shall emit a typed
  `reconcile-protected-path-drift` REQ-GGUARD-112 warning
  when reconcile finds these missing root ownership or the immutable
  flag; re-applying `+i` remains a root-run repair action
  (`sudo make -C <workspace-root> install-hooks-recursive`, a target of the
  workspace-root Makefile) and stays outside guard duties.

---

## Dedicated Git execution identity (`wsgit`)

Decision: [ADR-0001](../decisions/ADR-0001-git-execution-identity.md).
Design: [SPEC-GIT-WSGIT](../specifications/SPEC-GIT-WSGIT.md).
Research: [RESEARCH-GIT-EXEC-IDENTITY-2026-11](../research/RESEARCH-GIT-EXEC-IDENTITY-2026-11.md).

These requirements amend the capability-loan model. REQ-GGUARD-001 gains
`cap_setuid` and `cap_setgid`; the `sealed/git` file capability required by the
2026-11-20 interim remediation is removed. REQ-GGUARD-105/106 (capability loan)
and REQ-GGUARD-175/176 (uniform root ownership of `.git`) are amended by
REQ-GGUARD-188 and REQ-GGUARD-189 below. All other requirements stay in force.

REQ-GGUARD-210 .. REQ-GGUARD-216 were added by the 2026-11-28 attack surface
review (ADR-0001 amendment). They amend REQ-GGUARD-190/191/192/193/195/197/198
as shown and add the no-follow, execute-ACL, gitfile, grant-scope, HOME-override,
policy-addition and isolation-scope controls.

REQ-GGUARD-217 and REQ-GGUARD-218 were added 2026-12-01 after the first agent
push reached the provisioned agent and was refused there. They amend
REQ-GGUARD-193: the per-user agent runs as `wsgit` rather than root, because
OpenSSH admits only its own uid or root as a peer, and `/usr/bin/ssh` is
contained so the wrapper's allowlist is backed by an enforced control rather
than relied on alone. See SPEC-GIT-WSGIT 6.1 and attack surfaces S19 and S20.

REQ-GGUARD-219 .. REQ-GGUARD-223 were added 2026-12-02 after S16 was diagnosed.
Agent-side `git fetch` and `git push` failed on every internal subcommand. Two
barriers were stacked: the guard execute ACL omitted `wsgit` (EACCES), and behind
it the kernel's capability-dumb safety check refused execve of the
capability-bearing guard from an empty bounding set (EPERM). REQ-GGUARD-219
closes the first. REQ-GGUARD-220 closes the second with a capless exec-path
frontend that passes descriptors rather than capturing output. REQ-GGUARD-221
and REQ-GGUARD-222 make every brokered approval and refusal auditable in a
kernel append-only sink, because the broker approves executions the user never
typed. REQ-GGUARD-223 holds confinement unchanged. They amend REQ-GGUARD-211
(the execute grant now includes `wsgit`) and REQ-GGUARD-021a (allow evidence is
no longer limited to root sudo-gated subcommands). See SPEC-GIT-WSGIT 7 and 13.6,
SPEC-AUDIT 6, and `docs/research/RESEARCH-GIT-EXEC-PATH-2026-12.md`.

REQ-GGUARD-224 was added 2026-12-02 after a root `git commit` passed every
pre-commit gate and then failed at the final message write. The refusal was
`EACCES` rather than `EPERM`, and survived widening the file to `0666`; root held full
capabilities and was AppArmor-unconfined. `strace` showed
`openat(".git/COMMIT_EDITMSG", O_WRONLY|O_CREAT|O_TRUNC, 0666) = -1 EACCES` while
the same process created `.git/index.lock` successfully, and `touch` on the same
file succeeded because `utimensat` carries no `O_CREAT`. The cause was
`fs.protected_regular=2` acting on the sticky, group-writable `.git` directory
against a `wsgit`-owned file. It amends REQ-GGUARD-188 (mutable state is root-owned
with an ACL grant instead of `wsgit` ownership) and ADR-0001 decision 5. See SPEC-GIT-WSGIT
4.8 and `docs/research/RESEARCH-GIT-EXEC-PATH-2026-12.md` 11.

- **REQ-GGUARD-185**: The deployment shall provision a dedicated system identity
  `wsgit` (user and group) with no login shell, no writable home, no
  supplementary groups, and no capability in any set. The guard shall resolve
  it by name at run time and shall fail closed with exit 3 and a remediation
  hint when it is absent.
- **REQ-GGUARD-186**: The guard binary shall carry exactly
  `cap_setpcap,cap_chown,cap_dac_override,cap_fowner,cap_setuid,cap_setgid,cap_sys_admin=ep`
  in the `host-exec` deployment class. `cap_sys_admin` is held only to unshare the
  private mount namespace of SPEC-GIT-WSGIT 7.6 and shall never be loaned to the
  Git child. `sealed/git` and `git-ssh-wrapper` shall
  carry no file capability. `sealed/git` shall be `root:root` mode `0700`, or
  `0710` with a `wsgit` execute-only ACL. The guard binary's execute access shall
  be restricted per REQ-GGUARD-211. Drift from this state shall be reported as
  CRITICAL.
- **REQ-GGUARD-187**: The child exec path shall, in this order: clear the
  inheritable set, clear the ambient set, drop every capability from the
  bounding set, set the supplementary group list to the `wsgit` group, set the
  real/effective/saved gid to `wsgit`, set the real/effective/saved uid to
  `wsgit`, set `umask(0o002)`, set `no_new_privs`, then `execve` real Git. Every
  step shall be async-signal-safe. A failure shall write the fixed
  `CHILD_SETUP_CAP_FAIL` status byte and exit; the parent shall map it to
  `MissingCap` (exit 3). After exec, real Git shall have empty permitted,
  effective, inheritable, ambient and bounding sets.
- **REQ-GGUARD-188**: Ownership of the git dir shall be split by **lock state**
  rather than by owner. Root shall own every path under the git dir. The policy paths
  (`.git` itself, `config`, `config.worktree`, `hooks/` and its contents, `info/`
  and its contents, `commondir`, `gitdir`, and `.gitmodules`) shall additionally
  carry the filesystem immutable flag. All other git-dir state, including
  `objects/`, `refs/`, `logs/`, `index`, `HEAD`, `packed-refs`, and every transient
  file Git creates, shall be mutable: root-owned, unlocked, and carrying a POSIX
  access ACL granting `wsgit` write (REQ-GGUARD-224). The policy set shall be an
  allowlist of names; any unnamed entry is mutable. Mutable files shall be `0o664`
  and mutable directories `0o775` so the agent can read but not write Git state.
  Mutable state shall **not** be `wsgit`-owned: root ownership of git-dir
  metadata is the recorded design, and `wsgit` reaches the content through the
  named grant.
- **REQ-GGUARD-189**: The `.git` directory shall remain root-owned, mode
  `0o775`, and shall carry a POSIX access ACL granting `wsgit` `rwx` with mask
  `rwx`. It shall **not** carry the sticky bit: `check_sticky` would refuse
  `wsgit`'s rename of a root-owned mutable entry, and Git writes the index by
  renaming `index.lock` over it (REQ-GGUARD-234). Root-owned policy paths shall
  be sealed immutable by the installer instead, which blocks unlink and rename
  per inode. The guard shall ensure this ACL on every lock pass, writing only
  when it differs, and shall report an unsealed policy path as drift.
- **REQ-GGUARD-190**: The worktree shall remain agent-owned and its ownership
  shall never be changed by the grant. The guard shall ensure a POSIX access ACL
  on the worktree root and its entries that **preserves each entry's existing
  owner, group and other permission bits** and adds `wsgit` `rwX` with an
  explicit `mask::rwx`. A default ACL granting `wsgit` `rwX`, the invoking agent
  `rwX` and an explicit `mask::rwx` shall be set **only on the worktree root and
  the git dir**. Every other directory is excluded: a default ACL is a permanent grant and
  every file created later inherits it. The explicit mask is required so a file
  created with a restrictive mode does not remove `wsgit` access. The walk shall
  prune `.git`, `.venv`, `node_modules` and `target`.
- **REQ-GGUARD-191**: POSIX ACLs shall be read and written through the
  `system.posix_acl_access` and `system.posix_acl_default` extended attributes.
  The syscalls shall live in the single reviewed unsafe boundary
  (`linux_ffi`, REQ-GGUARD-121) and shall be the **no-follow** forms
  (`lsetxattr`, `lgetxattr`). No new crate dependency shall be introduced.
- **REQ-GGUARD-192**: Repository discovery shall keep working under `wsgit`
  through the existing command-scope `safe.directory` injection. For a caller
  whose euid is `wsgit` **and** which carries the guard session marker injected
  by the parent, the guard shall preserve the incoming `GIT_AUTHOR_*` and
  `GIT_COMMITTER_*` values, which originate from the guard-injected parent
  environment. A `wsgit` caller without the marker shall be treated as an
  ordinary caller. The uid alone shall not be sufficient.
- **REQ-GGUARD-193**: `git-ssh-wrapper` shall accept an `--origin-user <name>`
  argument only when its own euid is `wsgit` and the guard session marker is
  present, and shall reject it for every other caller. The argv allowlist shall
  reject `--origin-user` arriving through a crafted URL. Provisioning shall
  **not** grant `wsgit` read access to any private key. Authentication shall use
  an ssh-agent socket: provisioning shall load each fleet user's key into a
  persistent per-user ssh-agent **running as `wsgit`**, per REQ-GGUARD-217, and
  shall grant `wsgit` traverse access on its root-owned directory and connect
  access on the socket by ACL. The wrapper shall not spawn its own agent and
  shall not read key files. It shall resolve the provisioned socket for the
  origin user and shall not use the caller's `SSH_AUTH_SOCK`, which lives in a
  `0700` per-user runtime directory `wsgit` cannot traverse.
  `SSH_AUTH_SOCK` shall be forwarded only for `fetch`, `push` and `ls-remote`
  and stripped otherwise. `IdentityFile` shall name the provisioned key pair
  rather than the public half.
  `UserKnownHostsFile` shall live in a **persistent** `wsgit`-owned `0o700`
  directory under `/var/lib/workspace-guard-wsgit`; `/run/workspace-guard-wsgit`
  shall hold per-boot ephemeral state only. The agent shall reach neither. The
  argv and host allowlists of REQ-GGUARD-160..163 are unchanged, and shall be
  backed by REQ-GGUARD-218 rather than relied on alone.
- **REQ-GGUARD-194**: Hooks shall remain root-owned `0o755` and shall execute as
  `wsgit`. A nested guard invocation from a hook shall apply REQ-GGUARD-192.
- **REQ-GGUARD-195**: Migration shall be idempotent and shall cover every
  repository inside the recorded workspace root: provision the identity, set
  the guard capabilities, remove the Git and wrapper capabilities, restrict
  guard execute access per REQ-GGUARD-211, create the persistent and per-boot
  state directories, grant agent-socket access, apply the worktree ACLs per
  REQ-GGUARD-190, and re-own the git dir per REQ-GGUARD-188/189. The previous
  delivery mode shall be recorded so rollback is possible. Migration shall never
  descend into `.venv`, `node_modules` or `target`, and shall never modify a
  root-deployed artifact. `WORKSPACE_ROOT` shall be resolved physically so a
  symlinked checkout path cannot widen the walk to `/`.
- **REQ-GGUARD-196**: Rollback shall restore the `sealed/git` file capability,
  remove the `wsgit` ACL entries from the git dir and from mutable git-dir state,
  and restore the recorded delivery mode. Mutable state is already root-owned
  (REQ-GGUARD-224), so rollback shall not re-own it. The `wsgit` account may
  remain provisioned.
- **REQ-GGUARD-197**: Post-exec reconcile shall verify REQ-GGUARD-186, 188, 189,
  190 and 224 and shall report drift as fatal (exit 74) with the Git result
  standing, as in REQ-GGUARD-176. It shall additionally verify that no private
  key is readable by `wsgit`, that the persistent trust store exists and is
  `wsgit`-owned `0o700`, and that the guard carries the REQ-GGUARD-211 execute
  ACL.
- **REQ-GGUARD-198**: Every failure shall be surfaced. There shall be no
  reduced-assurance mode. A **pre-exec** ownership or ACL failure shall abort the
  invocation with exit 3 before real Git runs; it shall not be logged and
  ignored. A collapsed worktree ACL mask shall fail the Git write visibly, and
  an operator repair target shall re-apply the ACLs. The repair shall never be
  an agent capability.
- **REQ-GGUARD-199**: Adoption shall require feasibility gates G1 through G7
  and attack-surface gates G9 through G16 from the research document to pass in
  a disposable QEMU guest. The host shall not change until the operator reviews
  the evidence. Landlock shall not be a dependency; its ABI may be recorded as
  information only.
- **REQ-GGUARD-210**: Ownership and ACL operations on git-dir and worktree
  entries shall never follow a symlink. The guard shall use no-follow syscalls
  (`lchown`, `lsetxattr`, `lgetxattr`) or skip the entry. A symlink at `.git`
  itself shall be refused with exit 3 before any ACL is written.
- **REQ-GGUARD-211**: The guard binary shall restrict execute access by ACL to
  the fleet principal and group, with `other::---`. Read and write shall remain
  root-only. File capabilities are granted to any executor, so a
  world-executable guard would let every local uid reach the Git identity.
- **REQ-GGUARD-212**: A `.git` entry that is a regular file (submodule or linked
  worktree gitfile) shall be locked as a root-owned `0o644` policy file. The
  directory mode `0o775` shall never be applied to a regular file. The real
  gitdir shall be resolved from the gitfile and the ownership split applied
  there.
- **REQ-GGUARD-213**: Scope shall select the execution identity. Permission
  to run is decided separately. The guard shall grant the Git identity access only to repositories
  inside the recorded workspace root or clones of provisioned remotes. In those
  repositories real Git shall run as `wsgit` with the ownership split and
  worktree ACLs. In any other repository real Git shall run as the **calling
  uid** with an empty capability set and a cleared bounding set, and the guard
  shall write no ACL, no ownership change and no lock. The guard shall never
  grant access to a caller-chosen path it does not already protect.
- **REQ-GGUARD-214**: The guard shall override `HOME` to the `wsgit` persistent
  state directory for every non-privileged caller, applied **after** the
  environment allowlist filter. A caller-supplied `HOME` shall not reach real
  Git. Privileged root operators shall keep their own `HOME`.
- **REQ-GGUARD-215**: The dangerous git-config key policy shall additionally
  block `pager.*`, `uploadpack.packObjectsHook`, `core.worktree`,
  `core.attributesFile`, `init.templateDir`, `core.bare`, `remote.*.url`,
  `core.sharedRepository`, `interactive.diffFilter` and `help.htmlPath`. The
  argv scanner shall block `--template` and `--template=` for `init` and
  `clone`. These are root-owned policy files; changes shall go through the
  operator yaml editor, never a hand edit.
- **REQ-GGUARD-216**: The single shared `wsgit` identity is accepted for a
  single-operator host. Cross-repository and cross-user confidentiality of Git
  mutable state shall be documented as **not** a property of this design. The
  documentation shall name per-user Git identities and per-repo groups as the
  upgrade path if the host becomes multi-tenant.
- **REQ-GGUARD-217**: The provisioned per-user ssh-agent shall run as the `wsgit`
  identity. OpenSSH `ssh-agent` admits a connecting peer only when the peer euid
  equals the agent's own uid or is root, so a root-owned agent refuses `wsgit`
  and no ACL can override that check. Root shall still create the socket
  directory, set the ACL and load the key, because root is exempt. The private
  key file shall remain `0600 root:root` with no `wsgit` ACL. The unit shall set
  `NoNewPrivileges=yes`, because `/usr/bin/ssh-agent` is setgid `_ssh`. The
  resulting residence of key material in a `wsgit`-owned address space shall be
  documented as attack surface S20 and bounded by the Yama `ptrace_scope`
  required by REQ-EXEC-121. The agent shall be spawned by systemd, never by a
  `wsgit` process, so that no `wsgit` process is its ancestor.
- **REQ-GGUARD-218**: `/usr/bin/ssh` shall be contained by the binary guard under
  a policy that constrains only the Git identity. Root shall be allowed. A caller
  whose euid is `wsgit` shall be allowed only when the guard session marker is
  present **and** its parent executable resolves to the installed
  `git-ssh-wrapper`, verified as a root-owned immutable regular file. Every other
  uid shall be allowed, because no uid other than `wsgit` and root can connect to
  the agent socket, so none holds a signing oracle to bypass. A `wsgit`
  invocation failing either condition shall be refused. `ssh-add` shall carry
  the same policy, since the wrapper uses it to probe the agent. The
  `git-ssh-wrapper` entry in the binary lock shall never carry a deny-non-root
  policy, because the wrapper itself executes as `wsgit`.
- **REQ-GGUARD-219**: The guard shall grant execute access on `/usr/bin/git` to
  the `wsgit` identity in addition to the fleet login accounts. Real Git runs as
  `wsgit` and dispatches its subcommands through `/usr/lib/git-core`, whose
  entries resolve to the guard. `guard_fleet_login_accounts` excludes `wsgit`
  because it is a nologin system uid, so the grant shall be explicit. The grant
  shall be execute-only; read and write stay root-only and `other::---` shall be
  preserved. Drift from this state shall be reported CRITICAL. This grant is
  necessary but not sufficient: REQ-GGUARD-220 is the remaining control.
- **REQ-GGUARD-220**: The Git exec path shall resolve to a capless multicall
  frontend. The capability-bearing guard is excluded from that path. The confined identity has an
  empty capability bounding set, and a binary whose file effective capability
  bit is set is capability-dumb, so the kernel refuses execve with EPERM
  (capabilities(7)). No ACL, ownership or mode change can alter that. The
  frontend shall forward argv, the allowlisted environment and its actual
  stdin, stdout and stderr to the caller-domain guard parent over an `AF_UNIX`
  socketpair using `SCM_RIGHTS`; the parent shall run the normal guard engine,
  including multicall normalisation, and exec real Git with the received
  descriptors installed as 0, 1 and 2. Descriptor passing is required because
  Git wires subcommand stdout directly to the transport descriptor and reads a
  child's stdout while it runs; a capture-and-return channel cannot carry a
  pack. The frontend shall not resolve to an unguarded real Git, which would
  bypass the subcommand rules for every caller able to name the path. With no
  channel present the frontend shall exit nonzero so Git aborts; there shall be
  no alternate path.
- **REQ-GGUARD-221**: Every brokered execution shall be recorded in the verified
  root-owned audit sink before real Git runs, as `event=exec-allow` or
  `event=exec-deny`, using the existing `v=1` grammar and REQ-GGUARD-091 percent
  encoding, with `argc`, `argN` and `subcommand` so a brokered invocation is
  byte-identical in the log to a typed one. Records shall additionally carry
  `channel=exec`, the requesting client pid and a correlation id tying the exec
  to its parent invocation. A sink failure shall yield `GuardUnavailable` and
  the execution shall not happen. Denials shall be recorded too. The existing
  `should_audit_allowed` gate, which records only root-privileged sudo-gated
  subcommands, shall not be the control for brokered execs.
- **REQ-GGUARD-222**: The audit sink shall be kernel append-only. The installer
  shall set `FS_APPEND_FL` (`chattr +a`) on each per-uid sink file and on the
  sink directory, and shall pre-create the files for every provisioned uid using
  the same account enumeration as the fleet grant, plus `wsgit`. `open_locked`
  shall verify the flag on an existing file and fail closed when it is absent.
  The drift checker shall report a missing flag CRITICAL. The guard shall not be
  given `CAP_LINUX_IMMUTABLE`, which would also grant `+i` on arbitrary files.
  Rotation shall preserve the flag and shall never rewrite history.
- **REQ-GGUARD-223**: The broker shall not widen confinement. The exec'd child
  shall still drop to `wsgit` with an empty capability bounding set inside a
  policy-protected repository, and shall still run as the calling uid outside
  one. The frontend adds a channel and grants no privilege. A non-fleet uid shall still
  be unable to execute `/usr/bin/git`.
- **REQ-GGUARD-224**: Mutable git-dir state shall be root-owned and shall grant
  `wsgit` access through a named POSIX ACL entry, never through `wsgit`
  ownership. Mutable files shall carry `user:wsgit:rw-` and mutable directories
  `user:wsgit:rwx`, both bounded by `mask::rw-`/`mask::rwx`; a mutable file shall
  never grant `wsgit` execute. `gitown::check` shall verify owner, mode **and**
  the named grant, because root ownership without the grant locks the Git
  identity out. The guard shall not lower `fs.protected_regular` or drop the ACL
  mask to make a write pass.
  As amended 2026-12-03 by REQ-GGUARD-234: the original rule made `.git` sticky
  to protect root-owned policy, and recorded that under `fs.protected_regular=2`
  `may_create_in_sticky` returns `EACCES` for `O_CREAT` on an existing file whose
  owner differs from both the directory owner and the caller, so a `wsgit`-owned
  `COMMIT_EDITMSG` made every root commit fail. That measurement stands. The
  sticky bit is removed because `check_sticky` exempts only caller-owns-directory,
  caller-owns-victim and `CAP_FOWNER`, with no directory-owner-equals-victim-owner
  exemption, so it refused the confined identity's rename of the root-owned index
  and every agent commit failed with `unable to write new index file`. Policy
  protection moves to a per-inode immutable seal set by the installer.
- **REQ-GGUARD-225**: The Git identity constants (`GUARD_WSGIT_USER`,
  `GUARD_WSGIT_RUNTIME`, `GUARD_WSGIT_STATE`) shall have exactly one definition,
  in `scripts/lib/guard-wsgit.sh`. Every consumer shall resolve them through that
  lib. `deploy-guard` sources `lib/guard-install-audit.sh` standalone and calls
  `guard_install_audit_sinks` before any installer runs, so the constants shall
  resolve without `lib/guard-drift.sh`. A helper installed as a standalone copy
  shall receive the identity from its installer-written systemd unit and shall
  require it, carrying no duplicated default. An executing regression shall
  exercise the standalone source path under `set -u`; a source-text assertion
  alone is insufficient.
- **REQ-GGUARD-226**: The audit sink directory shall be secured by exactly one
  helper, `guard_secure_audit_dir` in `scripts/lib/guard-install-audit.sh`. Every
  installer that touches the directory shall call it and shall not chown or chmod
  the directory itself. Because `deploy-guard` seals the directory append-only
  before `install-shell-guard` runs, and the kernel refuses chown/chmod on an
  append-only inode, the helper shall correct ownership and mode only on observed
  drift, clearing the flag transiently and restoring it. The mode comparison shall
  normalize the caller's octal spelling against the `stat` form, so `0750` and
  `750` are the same state and a reconcile never toggles the flag without drift.
  An executing regression shall cover both the drift and the no-drift path on a
  sealed directory.
- **REQ-GGUARD-227**: A guard script shall resolve its own location with the
  `case`-guarded form required by SPEC-SHELL-GUARD 9, never the blanket
  `${SHG_SCRIPT_PATH:-${BASH_SOURCE[0]}}`. The variable is inherited by children,
  so a script exec'd by path would otherwise adopt its parent's directory.
  `deploy-guard` hashes `$SELF` for the reviewed-sha provenance check, so the
  blanket form there verifies the wrong file. A regression shall reject the
  blanket form anywhere under `scripts/` and shall prove by execution that a
  nested script keeps its own location.
- **REQ-GGUARD-228**: Exactly one owner shall reap the Git child. The broker
  service loop probes the child with `WNOHANG`, which reaps it, so the loop shall
  return that `WaitStatus` to the caller and the caller shall use it as the
  process outcome under REQ-GGUARD-100. When the loop returns without reaping,
  the caller shall perform the blocking wait itself. A second wait on an already
  reaped child returns `ECHILD` and shall never be mapped to a synthetic exit 1.
  An executing regression shall spawn a child with a known nonzero exit code and
  assert the loop hands that exact code back, and shall assert the no-channel
  path leaves the child reapable by the caller.
- **REQ-GGUARD-229**: Uninstall shall restore the Git exec path to stock helper
  dispatch. A failed install restores the previous guard instead
  (REQ-GGUARD-243). The exec path holds the capless exec client, a regular file, so
  `_restore_git_core` shall remove a regular file as well as a symlink before
  removing the dpkg-divert, and only when a restore source exists. A divert
  removal that cannot rename shall fail the restore explicitly. Leaving the
  client in place keeps the diversion active and makes every `git-*` helper
  demand a broker descriptor that no stock Git run supplies, which strands the
  host after an uninstall. The `dpkg-divert` test fixture shall model the
  real refusal to rename onto an occupied path. An executing regression shall
  restore a fixture whose exec path holds a regular-file client.
- **REQ-GGUARD-230**: Post-install structural verification shall accept the shape
  the installer produces. The exec path holds the capless exec client under
  REQ-GGUARD-220, so the verifier shall require a regular file at 0755 root:root
  carrying no file capability, and shall refuse a symlink or a directory. It
  shall report the same shape `guard-drift.sh` reports. Demanding a symlink to
  the capability-bearing guard rejects a correct install and rolls the release
  back, stranding the host on stock Git. An executing regression shall run the
  verifier against a regular-file client, a symlink, and a directory, and shall
  assert the mode and owner gate. The generated apt post-invoke hook shall apply
  the same shape: a regular-file client behind an active diversion is guarded,
  and a symlink, a non-file, or a missing diversion shall warn.
- **REQ-GGUARD-231**: The exec client shall use the inherited broker descriptor
  directly. A socket inode has no filesystem path, so `open` of
  `/proc/self/fd/<n>` returns `ENXIO` (errno 6) at every inode mode. Reopening
  the channel through procfs therefore fails for every brokered execution and
  aborts Git with `did not send all necessary objects`. Widening the inode mode
  does not change that result and shall not be performed. The client shall read
  and write the raw descriptor through an adapter that requires no `unsafe` and
  takes no ownership of it, shall confirm `S_IFSOCK` with `fstat` before speaking
  the protocol, and shall retry `EINTR`. Pipes reopen through procfs correctly,
  so the hook client's adoption path is unchanged. Executing regressions shall
  assert that a socket refuses a procfs reopen at 0600 and at 0666, that the
  adapter carries bytes in both directions over the inherited descriptor, that a
  non-socket descriptor is refused, and that a closed peer reads as EOF. An
  end-to-end regression shall drive the real client binary over a real inherited
  socketpair, assert the request header and the passed descriptors, and
  relay the parent's exit code and error payload. Adapter unit tests alone do
  not cover the client's own adoption path.
- **REQ-GGUARD-232**: The exec channel shall isolate concurrent clients. Git runs
  helpers concurrently on one guard invocation's channel: `clone` keeps
  `remote-https` alive while `index-pack` runs. The channel shall be
  `SOCK_SEQPACKET` so one `recvmsg` yields exactly one request, and the request
  parser shall be a cursor over that message that never reads the socket again.
  Each request shall carry a fourth descriptor, a reply socket private to that
  client, and the parent shall answer only on it. A response written to the
  shared channel is readable by whichever client reads first, which corrupts
  both clients and aborts the clone. The parent shall NOT wait for a policy
  child inline: it shall record the pid with that client's reply socket, reap
  asynchronously with `WNOHANG` from the service loop, and answer on the reply
  socket when the child exits. An inline wait stalls every other client for the
  lifetime of one helper, and `remote-https` lives for the whole transfer. Every
  exit path from the service loop shall drain the remaining children so no
  client waits for a reply that is never written. Executing regressions shall
  assert that two requests sent back to back are received as two separate
  messages, that two replies answered out of order reach their own clients, that
  a live child stays pending across a non-blocking reap while an exited child is
  answered, that two overlapping children are both answered, and that the real
  client binary relays each of two concurrent invocations' exit codes and error
  payloads without cross-talk.
- **REQ-GGUARD-233**: A privileged invocation in a policy-protected repository
  shall broker its hooks. Git prepends its exec path to a hook's `PATH`, and
  `GIT_EXEC_PATH` is dropped for every caller and injected only for the confined
  one, so a privileged hook resolved `git` to the capless exec-path client. That
  client demands an inherited descriptor, and a hook subprocess that closes
  inherited descriptors (Python's `subprocess` default) leaves it with `EBADF`
  and exit 126. The hook channel shall therefore be created for a privileged
  caller whenever the repository is in scope, and the privileged child shall
  receive the guard-owned hook client `PATH` so a hook shebang resolves to the
  capless hook client. The broker executes the hook in the caller domain, where
  `git` resolves to the guard and no descriptor is required. `GIT_EXEC_PATH`
  shall remain confined-only, so privileged helper dispatch keeps the exec
  channel and its `exec-allow` record. An executing regression shall assert the
  privileged hook-channel arm, the shared `PATH` injection condition, and that
  the exec path injection stays confined-only.
- **REQ-GGUARD-234**: The git dir shall not carry the sticky bit. With
  `fs.protected_regular=2` a sticky group-writable git dir forces mutable state
  to be root-owned, because `may_create_in_sticky` refuses `O_CREAT` on an
  existing file whose owner is neither the caller's nor the directory's. The
  kernel's `check_sticky` then refuses the confined identity's rename of that
  root-owned entry: its exemptions are caller-owns-directory, caller-owns-victim
  and `CAP_FOWNER`, and it has no directory-owner-equals-victim-owner exemption.
  Git writes the index by renaming `index.lock` over `index`, so a sticky git dir
  made every confined commit fail with `unable to write new index file`. Policy
  paths shall instead be sealed immutable, which blocks unlink and rename per
  inode. The guard shall read the flag and report an unsealed policy path as
  drift naming the repair, and shall never set it: `CAP_LINUX_IMMUTABLE` would
  also let it clear the audit sink's append-only flag (REQ-GGUARD-222). Sealing
  belongs to the installer, whose policy-name list shall mirror the guard's
  allowlist entry for entry. Hook installation writes inside the sealed hooks
  directory, so it shall lift that seal for the write and restore it on every
  exit path. An executing regression shall prove the kernel rule live: a foreign
  uid with an ACL grant renames a root-owned entry in a sticky directory with
  `EPERM`, and the same rename succeeds once the sticky bit is cleared.
- **REQ-GGUARD-236**: The index and object plumbing an approved porcelain forks
  internally shall be authorized structurally. `stash` is sudo-gated, so root may
  run it, but the builtin spawns `update-index`, `commit-tree`, `update-ref` and
  friends to snapshot and store the state. Those verbs are unconditionally
  blocked because a *caller* typing them bypasses the porcelain rules; the
  porcelain's own child is part of carrying out a command the guard already
  validated. The exemption shall require the parent to be the sealed real Git
  running `stash`, `merge`, `rebase`, `am` or `pull`, and shall cover
  `update-index`, `update-ref`, `read-tree`, `write-tree`, `commit-tree`,
  `checkout-index`, `merge-index` and `merge-file` only. `reset`, `clean`, `gc`,
  `prune` and every other porcelain-equivalent verb shall stay blocked. The
  block list in `config/git_guard_subcommands.yaml` shall not change: the
  authorization is structural, never a policy exception. A caller-issued
  plumbing verb has a shell parent and shall still be denied. An executing
  regression shall run a real privileged `stash push`/`pop` round-trip.
- **REQ-GGUARD-237**: A structural parent probe shall resolve the parentage of
  the process that actually issued the command. A typed invocation runs the
  engine in the guard process, so the subject is `self`. A brokered exec runs the
  engine in a policy child the guard parent forked, whose own parent is the
  guard; the subject shall then be the requesting client. The client was exec'd
  by the sealed real Git through the exec-path frontend, so its parent is that
  Git. Without this, the REQ-GGUARD-064 pull-rebase, REQ-GGUARD-183
  internal-stash and REQ-GGUARD-184 submodule-pin exemptions can never fire
  through the broker. An unreadable client pid shall deny, and shall never fall
  back to `self`. An executing unit test shall assert that an explicit pid reads
  that process's status and that an unreadable pid returns nothing. The original
  text identified the client by `SO_PEERCRED`; that was wrong and is corrected
  by REQ-GGUARD-239.
- **REQ-GGUARD-239**: A brokered child's sealed-Git parent shall be attested by
  the guard that launched that Git, from evidence the requester cannot forge.
  `SO_PEERCRED` shall not identify a requester: on a `socketpair` it names the
  process that created the pair, which is the guard, for every message, so the
  REQ-GGUARD-237 probe resolved the guard's own parentage and the
  REQ-GGUARD-064/183/184/236 exemptions never fired. A non-root
  `git merge --no-ff` therefore died on its internal `git stash create`.
  - The server end shall set `SO_PASSCRED` before the client end is inherited,
    and the sender pid shall come from the per-message `SCM_CREDENTIALS`
    record. A request without exactly one such record shall be refused.
  - The guard shall record the pid of the sealed real Git it forked and the
    subcommand the engine validated for it. A parent shall be attested only
    when the sender's `PPid` (world-readable `/proc/<pid>/status`) equals that
    pid. The guard shall not read the sealed Git's `/proc/<pid>/exe` or
    `cmdline`, and shall gain no capability for this.
  - The record shall be made only when that Git runs in a domain the requester
    cannot control: the confined Git identity, or operator root. Out of scope,
    Git runs as the calling uid and its hooks are its direct children, so
    nothing shall be attested there.
  - The attestation shall be bound to the repository the parent command was
    validated for. A request whose resolved git dir is a different repository
    shall carry no parent. A repository nested inside the parent's shall count
    only for operator root and only for the REQ-GGUARD-184 submodule pin.
  - A brokered request without an attested parent shall authorize nothing and
    shall never fall back to the typed `/proc` probe. Typed invocations keep
    that probe unchanged.
  - No policy list changes: `stash` stays sudo-gated, the plumbing verbs stay
    blocked, and a caller-typed verb is still denied.
  - Executing unit tests shall use a real second process to prove that
    `SO_PEERCRED` names the creator, that the per-message record names the
    sender, and that only a direct child of the recorded Git is attested. An
    executing guest test shall run a non-root non-fast-forward merge in scope,
    with a clean and a dirty tree, and shall show the typed verbs still blocked.
    It shall also run a diverged `pull --rebase` in scope.
- **REQ-GGUARD-240**: A brokered guard shall resolve each request it serves from
  that request's own location operand or cwd. The `GIT_DIR` its broker set to
  name its repository shall be removed from its own environment once the value
  is resolved and copied into real Git's environment, because an ambient
  `GIT_DIR` overrides both `-C` and the cwd. A typed invocation shall keep the
  value its caller set. A unit test shall assert both. An executing guest test
  shall run `pull --ff-only`, and an in-scope diverged `pull --rebase`, from
  local-path remotes whose objects the pull itself must transfer.
- **REQ-GGUARD-238**: A policy directory shall be protected at the directory as
  well as at its files. POSIX unlink permission derives from the parent
  directory, so an agent-writable `config/` lets the agent remove a root-owned
  `0644` policy file and recreate it agent-owned without writing the original
  inode. The guard shall therefore claim every directory declared in
  `config/shared_locked_paths.yaml` `policy_dir_paths` (compiled to
  `POLICY_DIR_PATHS`) as `root:root 0755` with no named ACL grant, and shall
  treat its **direct** children ending in the policy child suffix (`.yaml`) as
  `root:root 0644` policy with no named grant. The rule is non-recursive and
  applies only at the repository root; a nested `src/config/` is ordinary
  worktree. Every other child (`*.example`, `*.toml`, `*.bak.*`, subdirectories)
  shall keep its own owner and its own grants; propagating the directory's
  policy state to all children is forbidden. One declaration shall drive the
  pre-exec ownership lock, the worktree ACL walk, and post-exec reconcile, so
  the three cannot disagree and a fresh clone is protected without a mutating
  porcelain. Runtime and application configuration shall not reside in a policy
  directory. An executing test shall attempt a real unlink and recreate of a
  root-owned policy file inside an agent-writable policy-directory fixture and
  assert refusal; a file-level write check alone is not sufficient evidence,
  because it passes while this bypass is open.
- **REQ-GGUARD-241**: An allowed `git worktree add` shall complete for an agent
  in an in-scope repository. Git forks `update-ref HEAD <oid>` or
  `symbolic-ref HEAD refs/heads/<name>`, then `reset --hard
  --no-recurse-submodules`. Those children, in exactly those shapes with an
  optional `--quiet` where Git adds it, shall be authorized only when:
  - the sender is a direct child of the sealed Git this guard launched for
    `worktree` (REQ-GGUARD-239);
  - the target is `<common git dir>/worktrees/<name>` of the same repository,
    and its `gitdir` record and the worktree's gitfile name each other;
  - the worktree is new: `locked` present, no `index`, and no entry but `.git`.

  The exec client shall report Git's `GIT_DIR` under a separate hint name. The
  hint is untrusted, shall never reach real Git, and shall select nothing unless
  every condition above holds. The child shall run inside the new worktree, so
  it can never change the checkout Git was called from. A typed `reset`,
  `update-ref` or `symbolic-ref` shall stay blocked for every user, and no policy
  list changes. Out of scope nothing is attested, so `worktree add` stays
  unavailable there. An executing guest test shall prove add, edit, commit,
  lock, unlock, move and root removal, and shall prove that uncommitted work in
  the main checkout survives.
- **REQ-GGUARD-242**: The ownership lock and the post-exec reconcile shall
  protect the policy files of a linked worktree exactly as in the main checkout.
  For a linked git dir the worktree root shall come from its root-owned `gitdir`
  record, never from the parent directory `.git/worktrees`. An unreadable record
  shall fail closed. Git creates `commondir` and `gitdir` after the installer
  has sealed the repository, so for a linked git dir these two files shall be
  root-owned but need not be immutable. A linked worktree has no hooks folder of
  its own, so the hook broker shall verify and run the hooks in
  `<common git dir>/hooks`. It shall find that folder from the location of the
  linked git dir, never from the `commondir` record.
- **REQ-GGUARD-243**: A failed install shall leave the host as protected as it
  was before. Accounts, permissions, the worktree ACL scan and the audit sinks
  shall run before any live guard file changes. Every release file shall then be
  staged beside its live path with its final mode, owner, capabilities and ACL,
  and tested at the live paths inside a private mount namespace. Only a release
  that passes shall go live, by one rename per file. The old files shall be kept
  until the live check and the shell guard install both pass, and any failure or
  signal before that shall put them back with the same inode, capabilities, ACL
  and flags. An install shall never restore stock Git over a guard; only
  `uninstall` may do that. A failed first install shall leave the original Git
  and shall say that the host is unguarded. The ACL scan shall skip a path that
  another process deleted during the scan and shall fail on every other error.
  The guest gate `scripts/podman/e2e-install-faults.sh` shall break the scan, a
  release file, the guard itself, the next installer and the install process, and
  shall prove after each that the live files are unchanged and still block.
  Limit: the renames are atomic one by one. SIGKILL or a power loss between two
  of them is not covered; rerunning the deploy repairs it.

---

## Constraints

- **Rust toolchain**: exact repository-pinned toolchain from REQ-GGUARD-120; an
  arbitrary system `rustc` or merely meeting a minimum version is insufficient.
- **Runtime direct dependencies**: isolated-package `libc`, minimal-feature
  `nix`, and mode-optional `caps` only. Build dependencies and their complete
  transitive/proc-macro closure are separately allow-listed under REQ-GGUARD-122.
  No `clap` or argument parsing framework is permitted.
- **Static linking required**: no dynamic substitute or final dynamic dependency.
- **Target**: pinned `x86_64-unknown-linux-musl` static PIE only. Missing target,
  linker, stack-protection support, or verifier is a hard provisioning failure;
  there is no GNU or architecture substitute.
- **No shell, no Python, no interpreter**: the binary is fully self-contained.
- **Binary size target**: under 500KB stripped.
- **Deployment is via `make build-guard` + `make deploy-guard`**: the `make install` flow shall NOT handle git or the git guard.

## Non-Requirements

- **Contract check logic**: the WORKSPACE-CI contract checks remain in shell (`checks_quality.sh`). The guard only invokes them; it does not re-implement them.
- **Pre-commit hook generation**: hook installation is handled by WORKSPACE-CI's `make install-hooks`.
- **Tier/enforcement resolution**: `project_enforcement.yaml` parsing is done by the WORKSPACE-CI shell script. The guard binary performs no such parsing.
- **Exempt-registry parsing**: the guard reads only the `path` scalars of the exempt-project registry with a bounded, byte-oriented line scan (REQ-GGUARD-179). It does not parse that registry as YAML at runtime. The registry is not the WORKSPACE-CI tier registry: tier and quality-gate resolution remain delegated to WORKSPACE-CI (REQ-GGUARD-083).
- **Interactive prompts**: the guard never prompts the user. It blocks or allows. User interaction is the responsibility of pre-commit hooks.
- **Network operations**: the guard does not make any network requests. All checks are local.
- **Windows/macOS support**: this binary is Linux-only. SUID has no equivalent on Windows, and macOS has different security semantics.
- **Subcommand aliasing**: the guard does not support git aliases. Aliases are resolved by real git after the guard passes through.
- **Custom block lists**: the destructive command list is hardcoded in the binary and fixed at runtime. Configuration lives in WORKSPACE-CI's shell-based pre-commit hooks and stays outside the guard.
