# SPEC-GIT-GUARD-DEPLOYMENT

**Status:** ACTIVE  
**Date:** 2026-07-14  
**Derived from:** `docs/PLAN-GUARD-DEPLOYMENT-RECONCILIATION.md`
**Amended by:** [SPEC-GIT-WSGIT](SPEC-GIT-WSGIT.md) (2026-11-28)

## Amendment 2026-11-28: host-exec capability set and delivery

The `host-exec` class is amended by [SPEC-GIT-WSGIT](SPEC-GIT-WSGIT.md). Where
this file and SPEC-GIT-WSGIT disagree, SPEC-GIT-WSGIT governs.

- The guard carries **seven** capabilities:
  `cap_setpcap,cap_chown,cap_dac_override,cap_fowner,cap_setuid,cap_setgid,cap_sys_admin=ep`.
  `cap_sys_admin` is held only to unshare the private mount namespace that gives
  the confined Git child an execable `/bin/sh` (SPEC-GIT-WSGIT 7.6).
- `sealed/git` and `git-ssh-wrapper` carry **no** file capability. The
  `cap_dac_override` loan to `git.original` described below is withdrawn.
- Real Git runs as the dedicated `wsgit` identity with an empty capability set
  and a cleared bounding set.
- `sealed/git` is `root:root` `0700`, or `0710` with a `wsgit` execute-only ACL.
- Guard execute access is ACL-restricted to the fleet (`other::---`).
- `NoNewPrivileges=0` is still required on the **guard**, because file-capability
  delivery is defeated by `no_new_privs`. The guard sets `no_new_privs` in the
  **child** after the uid switch, where it is required and harmless.

The `sandbox-service` class is not amended by this decision and is not the
deployment target for the Git identity work.

## Deployment classes (git only)

| Class | Install target | Cap source |
|-------|----------------|------------|
| host-exec | `make deploy-guard` | `setcap` on `/usr/bin/git` |
| sandbox-service | `make install-sandbox` | systemd `AmbientCapabilities` |

One host runs one git class. Two git classes on one host is forbidden.
The host-exec class carries the seven workload capabilities listed above
(`cap_setpcap`, `cap_chown`, `cap_dac_override`, `cap_fowner`, `cap_setuid`,
`cap_setgid`, `cap_sys_admin`) in Effective and Permitted with
`NoNewPrivileges=0`; `cap_sys_admin` serves only the confined child's private
mount view (SPEC-GIT-WSGIT 7.6). Sandbox-service supplies its set in Ambient
and Permitted; the guard promotes them to Effective after verification. The
`cap_dac_override` loan to `git.original` is withdrawn: real Git runs as the
dedicated `wsgit` identity with an empty capability set, and the exec path
holds a capless client (SPEC-GIT-WSGIT 7.2). Unknown and no-subcommand
invocations are capless after exec.

## Host binding

The install does not depend on the machine's hostname. A host is bound to a
class by its own state: the host-provision gate
(`/usr/lib/workspace-guard/host-provision.ok`) and the installed record below.
Install refuses an unprovisioned host and a class mismatch. No env override.
`config/shared_host_profiles.yaml` is no longer read by any script.

`scripts/install-git-guard check-host` runs the same refusals read-only
(`setcap`/`getcap` present, provision gate, installed class). `deploy-guard`
runs it before it builds or installs anything.

## Installed record

`/usr/lib/workspace-guard/deployment-class` - values `host-exec` or
`sandbox-service`. Drift, check, and the Rust binary read this file.

## host-exec install

1. Assert the host-provision gate is complete
2. Refuse if `deployment-class` differs without uninstall
3. Refuse legacy `delivery.mode=pam` without uninstall
4. Scrub pam artifacts (`capability.conf` block, pam_cap auth lines)
5. `setcap cap_setpcap,cap_chown,cap_dac_override,cap_fowner=ep /usr/bin/git`
6. Write `deployment-class=host-exec`
7. Provision the exempt-project registry (REQ-GGUARD-182): create
   `/etc/workspace-guard/` (`root:root` `0755`) and, if absent, an empty
   immutable `/etc/workspace-guard/exempt-projects.yaml` (`root:root` `0644`);
   an existing registry is preserved byte-for-byte and only re-verified
8. Verify `runuser -u <agent> -- git --version`

### Order and failure (REQ-GGUARD-243)

The list above says what an install does. This is the order that keeps the host
protected:

| Phase | Work | A failure leaves |
|-------|------|------------------|
| Prepare | accounts, state dirs, sealed Git, ACL scan, audit sinks | the live guard untouched |
| Stage | `.<name>.guard-new` beside each live file, final caps and ACL | the live guard untouched; staged files removed |
| Test | staged files bind-mounted over the live paths in a private mount namespace; blocks and agent access checked | the live guard untouched |
| Swap | old file kept as the hard link `.<name>.guard-old`, one rename per file | the old files put back |
| Live check | same checks on the live files, then the shell guard installer (`GUARD_NEXT_INSTALLER`) | both old guards put back |
| Finish | `.guard-old` copies deleted | the new guard live |

Diversions are added with `--no-rename` after the package copy exists, so
`/usr/bin/git` and the exec path never go missing. An install never restores
stock Git; `uninstall` does. Code: `scripts/lib/guard-swap.sh`,
`guard-stage.sh`, `guard-install-modes.sh`. Gate:
`scripts/podman/e2e-install-faults.sh`.

Limit: each rename is atomic, the set of them is not. SIGKILL or a power loss
mid-swap can leave old and new files mixed; rerun `sudo make deploy-guard`.

## Drift / check

`make check-guard-host-exec` reads `deployment-class` only. Verifies file caps
and functional probe via `runuser`. It also reports exempt-registry
owner/group/mode/non-writability/immutable drift read-only (REQ-GGUARD-182),
without modifying the registry or requested Git state. `make check-guard`
hard-fails.

## Runtime

`workspace-guard` enforces cap source per `deployment-class`:

- **host-exec:** effective+permitted from file exec (NNP=0)
- **sandbox-service:** ambient+permitted

## Removed

- `make install-guard`, `make check-guard` (hard-fail)
- `install_capability_delivery()`, pam git install, XOR/secondary probes
- `GUARD_ALLOW_FUNCTIONAL_FAIL`, `GUARD_DELIVERY`, class-switching env vars
