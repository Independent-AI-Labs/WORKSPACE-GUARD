# lib/guard-install-preflight.sh - git guard install preflight and mode resolution
#
# Sourced by scripts/install-git-guard before lib/guard-install.sh. NOT a
# standalone script. Inherits `set -euo pipefail` from the sourcing shell; do
# not add a shebang or `set` here.
#
# Depends on parent globals: CYAN, BOLD, RED, NC, log_info / log_warn /
# log_error. Data results are returned through caller-named output variables
# via `printf -v`, because the log helpers write to stdout and a captured
# stdout channel would mix evidence with log lines.

# Refuse to run where sudo cannot gain privileges, and verify the candidate
# binary exists and is a real ELF.
guard_install_validate_binary() {
    local guard_bin="$1"
    if grep -q '^NoNewPrivs:[[:space:]]*1' /proc/self/status; then
        log_error "Installer shell has NoNewPrivs=1; sudo cannot gain privileges here."
        log_error "Run from SSH/TTY root session: sudo make deploy-guard"
        return 1
    fi
    if [[ ! -f "$guard_bin" ]]; then
        log_error "Guard binary not found at $guard_bin"
        log_error "Install via: sudo make deploy-guard"
        return 1
    fi
    if ! file "$guard_bin" | grep -q ELF; then
        log_error "Guard binary is not a valid ELF: $guard_bin"
        return 1
    fi
    return 0
}

# Resolve the build mode from the in-process value or the recorded marker.
# Never guess: an unknown mode means the capability posture is unknown.
guard_install_resolve_mode() {
    local guard_bin="$1" outvar="$2"
    local mode_value="${GUARD_BUILD_MODE:-}"
    if [[ -z "$mode_value" ]]; then
        local mode_marker="${guard_bin}.mode"
        if [[ -f "$mode_marker" ]]; then
            mode_value="$(cat "$mode_marker")"
        fi
    fi
    if [[ -z "$mode_value" ]]; then
        log_error "No build-mode marker at ${guard_bin}.mode and no in-process build mode."
        log_error "Binary build mode (capability vs root-only) unknown; refusing to guess."
        log_error "Install via: sudo make deploy-guard (records mode)."
        return 1
    fi
    if [[ "$mode_value" != "capability" && "$mode_value" != "root-only" ]]; then
        log_error "Invalid build-mode marker '$mode_value' at ${guard_bin}.mode"
        return 1
    fi
    printf -v "$outvar" '%s' "$mode_value"
    return 0
}

# Capability mode needs setcap to grant non-root git access. A root-only build
# on a setcap-capable host is legal but leaves non-root users without git.
guard_install_check_setcap() {
    local install_mode="$1"
    if [[ "$install_mode" == "capability" && ! -x /usr/sbin/setcap ]]; then
        log_error "Binary is capability-mode but setcap is not installed on this host."
        log_error "Capability mode requires setcap (libcap2-bin) to grant non-root git access."
        log_error "Run 'make init', or rebuild root-only: BUILD_MODE=root-only make build-guard"
        return 1
    fi
    if [[ "$install_mode" == "root-only" && -x /usr/sbin/setcap ]]; then
        log_warn "setcap is available here, but the binary was built root-only."
        log_warn "A capability build would allow non-root users to run git; root-only will NOT."
    fi
    return 0
}

# Count non-root login users whose git would break under root-only mode.
guard_install_nonroot_count() {
    local outvar="$1"
    local count_value=0
    count_value=$(awk -F: '$3>=1000 && $3<65534 && $7 ~ /(bash|sh|zsh|fish)$/{c++} END{print c+0}' /etc/passwd) || count_value=0
    printf -v "$outvar" '%s' "$count_value"
    return 0
}

guard_install_banner() {
    local install_mode="$1" nr_count="$2"
    if [[ "$install_mode" == "root-only" ]]; then
        echo ""
        echo -e "${CYAN}${BOLD}═══════════════════════════════════════════════════════${NC}"
        echo -e "${CYAN}${BOLD} Git Guard: Root-Only Installation (SOFT BARRIER)${NC}"
        echo -e "${CYAN}${BOLD}═══════════════════════════════════════════════════════${NC}"
        echo ""
        echo "WARNING: Installing in root-only mode: this is a SOFT BARRIER."
        echo ""
        echo "  • NON-ROOT USERS CANNOT RUN GIT (the guard exits unless euid=0)"
        echo "  • The guard policy engine will still block destructive commands"
        echo "  • Root users can bypass the guard (see threat model docs)"
        echo "  • No chattr +i, no dpkg-divert, no apt hook"
        if [[ "$nr_count" -gt 0 ]]; then
            echo ""
            echo -e "${RED}${BOLD}  !! $nr_count non-root login user(s) detected.${NC}"
            echo -e "${RED}${BOLD}     Their git will be BROKEN by root-only mode.${NC}"
            echo -e "${RED}${BOLD}     For non-root users, use: sudo make deploy-guard${NC}"
        fi
        echo ""
        echo "Root-only is intended ONLY for root/PRoot/container environments."
        echo "See docs/ROOT-ONLY-MODE.md for the full threat model."
        echo ""
        echo "To uninstall: make uninstall-guard"
        echo ""
    else
        echo ""
        echo -e "${CYAN}${BOLD}═══════════════════════════════════════════════════════${NC}"
        echo -e "${CYAN}${BOLD} Git Guard: host-exec Installation${NC}"
        echo -e "${CYAN}${BOLD}═══════════════════════════════════════════════════════${NC}"
        echo ""
        echo "The Git Guard is a file-capability binary that wraps /usr/bin/git."
        echo ""
        echo "WHAT IT DOES:"
        echo "  • Relocates real git → /usr/lib/workspace-guard/sealed/git (0700, root-only)"
        echo "  • Installs guard binary → /usr/bin/git (0710 execute ACL, file capabilities)"
        echo "  • Grants workload caps via setcap on /usr/bin/git (host-exec class)"
        echo "  • Removes any prior pam_cap artifacts from earlier installs"
        echo "  • Gives users rights to run git ONLY through the guard"
        echo "  • Blocks: git reset --hard, git checkout --hard, git rebase,"
        echo "            git commit --amend, git push --force, git reset,"
        echo "            git checkout (destructive file restoration)"
        echo "  • Allows: git status, git log, git diff, git add, git commit,"
        echo "            git pull --ff-only, git fetch, git stash"
        echo "  • dpkg-divert protects from apt overwrites"
        echo "  • Immutable attributes (chattr +i) prevent tampering"
        echo "  • Logs every git invocation to /var/lib/workspace-guard/audit/"
        echo ""
        echo "To refresh after code changes:"
        echo "  sudo make guard-refresh   (workspace root; alias: refresh-guard)"
        echo "To uninstall git guard (preserves provision state):"
        echo "  sudo make guard-down"
        echo ""
    fi
    return 0
}

# A multi-user host must not quietly lose git for every non-root user.
guard_install_rootonly_gate() {
    local nr_count="$1"
    if [[ "${nr_count:-0}" -gt 0 ]]; then
        if [[ "${FORCE_ROOT_ONLY:-0}" != "1" ]]; then
            log_error "Refusing root-only install: ${nr_count} non-root login user(s) would lose git access."
            log_error "Multi-user host: use capability mode -> sudo make deploy-guard"
            log_error "To override (non-root git WILL break): FORCE_ROOT_ONLY=1 sudo make deploy-guard"
            return 1
        fi
        log_warn "FORCE_ROOT_ONLY=1: proceeding despite ${nr_count} non-root login users (their git will break)."
    fi
    return 0
}

# Interactive confirmation, skipped for reconcile and non-interactive runs.
# Returns 0 to proceed, 2 when the operator declined, 1 on a read failure.
guard_install_confirm() {
    if [[ "${GUARD_RECONCILE:-0}" == "1" ]] || [[ -f /usr/lib/workspace-guard/sealed/git ]]; then
        log_info "Reconciling git guard installation..."
    fi
    if [[ -t 0 ]] && [[ "${GUARD_NONINTERACTIVE:-0}" != "1" ]] \
        && [[ "${GUARD_RECONCILE:-0}" != "1" ]] && [[ ! -f /usr/lib/workspace-guard/sealed/git ]]; then
        echo -ne "${CYAN}${BOLD}Proceed with git guard installation? [y/N] ${NC}"
        local response
        if ! read -r response; then
            log_error "Could not read installation confirmation"
            return 1
        fi
        case "$response" in
            [yY][eE][sS]|[yY]) ;;
            *) log_info "Git guard installation cancelled."; return 2 ;;
        esac
    fi
    return 0
}

# The sealed tree is the single home for frozen real binaries and the
# dpkg-divert package slots (0700 root:root).
guard_install_sealed_dirs() {
    install -d -m 0700 -o root -g root "$GUARD_SEALED_DIR"
    install -d -m 0700 -o root -g root "$GUARD_SEALED_PKG_DIR"
    install -d -m 0700 -o root -g root "$(dirname "$GUARD_GIT_CORE_PKG")"
    return 0
}