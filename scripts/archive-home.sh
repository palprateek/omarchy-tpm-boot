# shellcheck shell=bash
# Resolve whose home directory a privileged run should search for the
# retained package archive (~/.local/state/m6-candidate-*).
#
# Precedence: validated $SUDO_USER home (when running under sudo with
# EUID=0) > $HOME > /root. An explicit OMAFAZE_ARCHIVE_DIR, when set,
# is passed to the resolver separately by callers and takes effect
# first. This only widens *where* the verified archive is looked up;
# resolve-release-pin.py hash/manifest verification is unchanged and
# authoritative. Invalid usernames and missing homes fail closed to
# the fallback (the resolver then simply finds no archive).
archive_home() {
    # Explicit override wins (packaged installs set this from
    # /etc/omafaze-disk/automation.conf ARCHIVE_HOME semantics via
    # OMAFAZE_ARCHIVE_DIR at call sites; root/pacman/systemd contexts
    # have HOME=/root and no SUDO_USER, so without an override the
    # resolver simply finds no dev archive - packaged installs use
    # --verify-installed against the shipped provenance instead).
    if [[ -n ${OMAFAZE_ARCHIVE_HOME:-} && -d ${OMAFAZE_ARCHIVE_HOME:-} ]]; then
        printf '%s' "$OMAFAZE_ARCHIVE_HOME"
        return 0
    fi
    if [[ ${EUID:-$(id -u)} == 0 && -n ${SUDO_USER:-} && $SUDO_USER != root \
       && $SUDO_USER =~ ^[a-z_][a-z0-9_-]*$ ]]; then
        local _home
        _home=$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6)
        if [[ -n $_home && -d $_home ]]; then
            printf '%s' "$_home"
            return 0
        fi
    fi
    printf '%s' "${HOME:-/root}"
}
