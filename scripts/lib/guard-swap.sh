# lib/guard-swap.sh - swap staged guard files into place as one step
#
# Sourced by the guard installers. NOT a standalone script. Inherits
# `set -euo pipefail` from the sourcing shell.
#
# A deploy must never leave the host less protected than it found it. Every
# file is staged beside its live path and tested there first. The commit saves
# each live file as a hard link, then renames the staged file over it. The
# saved link keeps the inode, so its capabilities, ACL and mode come back
# unchanged. Any failure restores what was live before the commit. Nothing here
# knows about stock Git or stock bash: only the uninstallers restore those.
#
# Use: guard_swap_begin; stage a file at "$(guard_swap_staged <live>)";
# guard_swap_add <live>; test the staged files; guard_swap_commit; check the
# live files; then guard_swap_finish, or guard_swap_restore on failure.

GUARD_SWAP_LIVE=()
GUARD_SWAP_DONE=()
declare -gA GUARD_SWAP_HAD=()
declare -gA GUARD_SWAP_FLAG=()

guard_swap_staged() { printf '%s/.%s.guard-new\n' "${1%/*}" "${1##*/}"; }
guard_swap_saved() { printf '%s/.%s.guard-old\n' "${1%/*}" "${1##*/}"; }

_guard_swap_error() { printf 'guard swap: %s\n' "$*" >&2; }
_guard_swap_exists() { [[ -e "$1" || -L "$1" ]]; }

# Prints yes or no. An unreadable attribute set is an error, never "no".
_guard_swap_immutable() {
    local attrs
    if [[ -L "$1" ]]; then
        printf 'no\n'
        return 0
    fi
    attrs="$(lsattr -d -- "$1")" || return 1
    case "${attrs%% *}" in
        *i*) printf 'yes\n' ;;
        *) printf 'no\n' ;;
    esac
}

guard_swap_begin() {
    GUARD_SWAP_LIVE=()
    GUARD_SWAP_DONE=()
    GUARD_SWAP_HAD=()
    GUARD_SWAP_FLAG=()
}

guard_swap_add() {
    local live="$1" staged
    staged="$(guard_swap_staged "$live")"
    if ! _guard_swap_exists "$staged"; then
        _guard_swap_error "nothing staged for $live"
        return 1
    fi
    GUARD_SWAP_LIVE+=("$live")
}

_guard_swap_one() {
    local live="$1" staged saved
    staged="$(guard_swap_staged "$live")"
    saved="$(guard_swap_saved "$live")"
    rm -f -- "$saved" || return 1
    GUARD_SWAP_HAD["$live"]=no
    GUARD_SWAP_FLAG["$live"]=no
    if _guard_swap_exists "$live"; then
        GUARD_SWAP_FLAG["$live"]="$(_guard_swap_immutable "$live")" || return 1
        GUARD_SWAP_HAD["$live"]=yes
        # Recorded before the first change, so a restore also covers a failure
        # between clearing the flag and the rename.
        GUARD_SWAP_DONE+=("$live")
        if [[ "${GUARD_SWAP_FLAG[$live]}" == yes ]]; then
            chattr -i -- "$live" || return 1
        fi
        ln -P -- "$live" "$saved" || return 1
    else
        GUARD_SWAP_DONE+=("$live")
    fi
    mv -fT -- "$staged" "$live" || return 1
}

guard_swap_commit() {
    local live staged
    for live in "${GUARD_SWAP_LIVE[@]}"; do
        staged="$(guard_swap_staged "$live")"
        if ! _guard_swap_exists "$staged"; then
            _guard_swap_error "staged file missing for $live; nothing was changed"
            return 1
        fi
    done
    for live in "${GUARD_SWAP_LIVE[@]}"; do
        if ! _guard_swap_one "$live"; then
            _guard_swap_error "cannot swap $live; restoring the previous files"
            guard_swap_restore || return 2
            return 1
        fi
    done
}

_guard_swap_restore_one() {
    local live="$1" saved now
    saved="$(guard_swap_saved "$live")"
    if _guard_swap_exists "$live"; then
        now="$(_guard_swap_immutable "$live")" || return 1
        if [[ "$now" == yes ]]; then
            chattr -i -- "$live" || return 1
        fi
    fi
    if [[ "${GUARD_SWAP_HAD[$live]}" == no ]]; then
        rm -f -- "$live"
        return
    fi
    # No saved link means the failure came before the rename: the live file is
    # still the original and only its flag needs restoring.
    if _guard_swap_exists "$saved"; then
        mv -fT -- "$saved" "$live" || return 1
    fi
    if [[ "${GUARD_SWAP_FLAG[$live]}" == yes ]]; then
        chattr +i -- "$live" || return 1
    fi
}

# Every file is attempted even when an earlier one fails.
guard_swap_restore() {
    local i live rc=0
    for ((i = ${#GUARD_SWAP_DONE[@]} - 1; i >= 0; i--)); do
        live="${GUARD_SWAP_DONE[i]}"
        if ! _guard_swap_restore_one "$live"; then
            _guard_swap_error "CRITICAL: cannot restore $live; saved copy: $(guard_swap_saved "$live")"
            rc=1
        fi
    done
    GUARD_SWAP_DONE=()
    guard_swap_discard || rc=1
    return "$rc"
}

# Drop staged files that were never swapped in.
guard_swap_discard() {
    local live rc=0
    for live in "${GUARD_SWAP_LIVE[@]}"; do
        rm -f -- "$(guard_swap_staged "$live")" || rc=1
    done
    return "$rc"
}

# The new files passed the live check. Remove the saved ones.
guard_swap_finish() {
    local live rc=0
    for live in "${GUARD_SWAP_DONE[@]}"; do
        rm -f -- "$(guard_swap_saved "$live")" || rc=1
    done
    GUARD_SWAP_DONE=()
    return "$rc"
}

# --- dpkg diversions ----------------------------------------------------------
# The diversion is recorded without --rename, which would leave the live path
# empty until the swap. The package copy is made first instead.
GUARD_SWAP_DIVERTS=()

guard_divert_active() {
    local listed
    listed="$(dpkg-divert --list "$1")" || return 1
    [[ "$listed" == *" to $2"* ]]
}

# Usage: guard_divert_add <live> <package-copy>
guard_divert_add() {
    local live="$1" pkg="$2" made=no
    if guard_divert_active "$live" "$pkg"; then
        return 0
    fi
    if ! _guard_swap_exists "$pkg"; then
        cp -a -- "$live" "$pkg" || return 1
        made=yes
    fi
    GUARD_SWAP_DIVERTS+=("$made|$live|$pkg")
    dpkg-divert --local --no-rename --divert "$pkg" --add "$live"
}

# Undo only the diversions this run added.
guard_divert_undo() {
    local entry made live pkg rc=0
    for entry in "${GUARD_SWAP_DIVERTS[@]}"; do
        IFS='|' read -r made live pkg <<<"$entry"
        if guard_divert_active "$live" "$pkg"; then
            dpkg-divert --local --no-rename --divert "$pkg" --remove "$live" || rc=1
        fi
        if [[ "$made" == yes ]]; then
            rm -f -- "$pkg" || rc=1
        fi
    done
    GUARD_SWAP_DIVERTS=()
    return "$rc"
}
