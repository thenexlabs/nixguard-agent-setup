#!/bin/bash
# Wazuh Active Response script: upgrades one package on Linux (Debian and Ubuntu) to fix a vulnerability, and, when
# asked to heal, repairs the common reasons an upgrade fails and tries again.
# NixGuard runs it as "!nixguard-patch.sh" with extra_args [patch|heal, <package>, <run id>, <fixed version or ->].
#
#   patch  upgrade once. On failure, diagnose why and report it. Nothing else on the host changes.
#   heal   the same, but on a failure it applies the one repair for that cause from the fixed list below, then tries
#          again. Each cause is repaired a bounded number of times, so it never loops.
#
# Causes it knows, and what heal does about each (anything not on this list is reported, never repaired):
#   lock-held          another apt or dpkg run (often unattended-upgrades) holds the lock   wait, then retry. Never kills it.
#   dpkg-interrupted   an earlier install stopped half way                                  dpkg --configure -a
#   broken-deps        unmet dependencies                                                    apt-get -f install --no-remove
#   disk-full          not enough space for the download                                     apt-get clean (downloaded .debs only)
#   index-corrupt      package index hash or size mismatch                                   remove partial lists, apt-get update
#   repo-unreachable   a mirror did not answer (DNS, network, 404)                           wait once, apt-get update
# Reported only, never repaired:
#   held               someone put the package on hold (apt-mark hold): that is a decision a person made
#   repo-untrusted     a repository's signature fails: NixGuard never adds or trusts a key
#   needs-removal      the upgrade would remove other packages: never done without a person
#   no-fix-available   the configured repositories have no version at or above the fixed version
#   not-installed      the package is not installed: patching never installs new software
#   upgrade-failed     anything else (the last lines of apt's output are in the log)
#
# Safety: nothing from the request reaches a shell; the package name and versions are checked against strict patterns.
# Upgrades use --only-upgrade (never installs), --no-remove (never removes) and keep local config files (confold).
# The Wazuh agent itself is never upgraded this way. The host is never rebooted: a pending reboot is reported.
# "success" means the installed version was read back and is at or above the fixed version (or the newest available
# when no fixed version is given). One result line goes to active-responses.log, the same shape as nixguard-remediate,
# which the manager rules 100918 and 100919 (nixguard_ar_rules.xml) store and the NixGuard app reads back.
#
# Tests: tests/linux-patch.test.sh runs every cause against fake apt-get, dpkg and df (NIXGUARD_PATCH_ROOT).

LOG_FILE="${NIXGUARD_AR_LOG:-/var/ossec/logs/active-responses.log}"
R="${NIXGUARD_PATCH_ROOT:-}"
# Seconds to wait before retrying a held lock or an unreachable mirror (tests set 0).
WAIT="${NIXGUARD_PATCH_WAIT:-30}"
LOCK_WAITS=8
# Free space wanted in the apt cache before an upgrade, in KiB.
MIN_FREE_KB=307200
TIMEOUT_S=900

OP=""; PKG=""; RUN_ID=""; FIXED=""; VERSION=""; HEALED=""

log_msg() { echo "$(date '+%Y/%m/%d %H:%M:%S') nixguard-patch: $1" >> "$LOG_FILE"; }

# Every value is validated (package, version, run id) or a fixed word from this file, so nothing needs JSON escaping.
emit_result() { # <success|failure> <reason>
    echo "$(date '+%Y/%m/%d %H:%M:%S') active-response/bin/nixguard-patch: {\"version\":1,\"command\":\"add\",\"parameters\":{\"program\":\"nixguard-patch\"},\"nixguard\":{\"action\":\"patch\",\"target\":\"$PKG\",\"run\":\"$RUN_ID\",\"result\":\"$1\",\"reason\":\"$2\",\"mode\":\"$OP\",\"installed\":\"$VERSION\",\"fixed\":\"$FIXED\",\"healed\":\"$HEALED\"}}" >> "$LOG_FILE"
}
finish() { # <success|failure> <reason>
    emit_result "$1" "$2"
    [ "$1" = "success" ] && exit 0 || exit 1
}

VERSION_RE='^[0-9][A-Za-z0-9.+~:-]{0,63}$'
installed_version() { # prints the installed version, or nothing when the package is not fully installed
    local line; line=$(dpkg-query -W -f='${db:Status-Abbrev} ${Version}' "$PKG" 2>/dev/null) || return 0
    case "$line" in "ii "*) ;; *) return 0 ;; esac
    line="${line#ii }"; line="${line# }"
    [[ "$line" =~ $VERSION_RE ]] && echo "$line"
}
candidate_version() {
    local v; v=$(apt-cache policy "$PKG" 2>/dev/null | sed -n 's/^ *Candidate: *//p' | head -1)
    [[ "$v" =~ $VERSION_RE ]] && echo "$v"
}
at_least() { dpkg --compare-versions "$1" ge "$2"; }
free_kb() { df -Pk "$R/var/cache/apt/archives" 2>/dev/null | awk 'NR==2 {print $4}'; }
with_timeout() { if command -v timeout >/dev/null 2>&1; then timeout "$TIMEOUT_S" "$@"; else "$@"; fi; }
APT_OPTS=(-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
apt_noninteractive() { DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a with_timeout "$@" 2>&1; }

# Reads apt's output and names the cause. The order matters: the first match wins.
diagnose() { # <apt output>
    local out="$1"
    case "$out" in
        *"Could not get lock"*|*"Unable to acquire the dpkg frontend lock"*|*"Unable to lock the administration directory"*|*"is another process using it"*)
            echo lock-held ;;
        *"dpkg was interrupted"*) echo dpkg-interrupted ;;
        *"No space left on device"*|*"You don't have enough free space"*) echo disk-full ;;
        *"NO_PUBKEY"*|*"is not signed"*|*"EXPKEYSIG"*|*"The following signatures were invalid"*|*"The following signatures couldn't be verified"*)
            echo repo-untrusted ;;
        *"Hash Sum mismatch"*|*"File has unexpected size"*) echo index-corrupt ;;
        *"Packages need to be removed but remove is disabled"*) echo needs-removal ;;
        *"Unmet dependencies"*|*"--fix-broken"*|*"you have held broken packages"*) echo broken-deps ;;
        *"Temporary failure resolving"*|*"Could not resolve"*|*"Failed to fetch"*|*"Connection failed"*|*"Unable to connect"*|*"404  Not Found"*|*"404 Not Found"*)
            echo repo-unreachable ;;
        *) echo upgrade-failed ;;
    esac
}

# How many times each cause may be repaired in one run.
max_repairs() { case "$1" in lock-held) echo "$LOCK_WAITS" ;; *) echo 1 ;; esac; }

# The one repair for a cause. Returns non-zero when there is none, or it did not work.
repair() { # <cause>
    case "$1" in
        lock-held) log_msg "Another apt or dpkg run holds the lock; waiting ${WAIT}s."; sleep "$WAIT" ;;
        dpkg-interrupted)
            log_msg "Finishing the interrupted dpkg run (dpkg --configure -a)."
            apt_noninteractive dpkg --configure -a --force-confdef --force-confold >> "$LOG_FILE" ;;
        broken-deps)
            log_msg "Installing missing dependencies (apt-get -f install --no-remove)."
            apt_noninteractive apt-get -f install -y --no-remove "${APT_OPTS[@]}" >> "$LOG_FILE" ;;
        disk-full)
            log_msg "Removing downloaded package files (apt-get clean)."
            apt-get clean >> "$LOG_FILE" 2>&1
            local kb; kb=$(free_kb)
            [ -n "$kb" ] && [ "$kb" -ge "$MIN_FREE_KB" ] ;;
        index-corrupt)
            log_msg "Removing partial package lists and refreshing the index."
            rm -rf "${R:-}/var/lib/apt/lists/partial/"*
            apt_noninteractive apt-get update -q >> "$LOG_FILE" ;;
        repo-unreachable)
            log_msg "A package mirror did not answer; waiting ${WAIT}s, then refreshing the index."
            sleep "$WAIT"; apt_noninteractive apt-get update -q >> "$LOG_FILE" ;;
        *) return 1 ;;
    esac
}

repaired_count() { # <cause>: times it was repaired in this run
    local n=0 c; IFS=',' read -ra done_list <<< "$HEALED_ALL"
    for c in "${done_list[@]}"; do [ "$c" = "$1" ] && n=$((n + 1)); done
    echo "$n"
}
note_repair() { # <cause>
    HEALED_ALL="${HEALED_ALL:+$HEALED_ALL,}$1"
    case ",$HEALED," in *",$1,"*) ;; *) HEALED="${HEALED:+$HEALED,}$1" ;; esac
}

# Handles a failed apt step: report it (patch), or repair it and let the caller try again (heal).
handle_failure() { # <apt output>
    local cause; cause=$(diagnose "$1")
    log_msg "apt failed ($cause). Last lines: $(printf '%s' "$1" | tail -n 3 | tr '\n' ' ' | cut -c1-300)"
    [ "$OP" = "heal" ] || { VERSION=$(installed_version); finish failure "$cause"; }
    if [ "$(repaired_count "$cause")" -ge "$(max_repairs "$cause")" ]; then
        log_msg "Already repaired $cause in this run; giving up."; VERSION=$(installed_version); finish failure "$cause"
    fi
    if repair "$cause"; then
        note_repair "$cause"; return 0
    fi
    note_repair "$cause"
    log_msg "The repair for $cause did not work, or there is none NixGuard does on its own."
    VERSION=$(installed_version); finish failure "$cause"
}

# --- Main ----------------------------------------------------------------------------------------------------------
read -r INPUT_JSON
[ -n "$INPUT_JSON" ] || { log_msg "Error: No input received from stdin."; exit 1; }
log_msg "Raw input received: $INPUT_JSON"
RAW_OP=$(echo "$INPUT_JSON" | jq -r '.parameters.extra_args[0] // empty')
RAW_PKG=$(echo "$INPUT_JSON" | jq -r '.parameters.extra_args[1] // empty')
RAW_RUN=$(echo "$INPUT_JSON" | jq -r '.parameters.extra_args[2] // empty')
RAW_FIXED=$(echo "$INPUT_JSON" | jq -r '.parameters.extra_args[3] // empty')
[[ "$RAW_RUN" =~ ^ngr-[a-f0-9]{16,32}$ ]] && RUN_ID="$RAW_RUN"
case "$RAW_OP" in patch|heal) OP="$RAW_OP" ;; *) log_msg "Error: refused operation."; finish failure invalid-operation ;; esac
# A Debian package name: lower case, never starting with "-", so apt cannot read it as an option.
[[ "$RAW_PKG" =~ ^[a-z0-9][a-z0-9+.-]{1,63}$ ]] || { log_msg "Error: refused package name."; finish failure invalid-package; }
PKG="$RAW_PKG"
if [ -n "$RAW_FIXED" ] && [ "$RAW_FIXED" != "-" ]; then
    [[ "$RAW_FIXED" =~ $VERSION_RE ]] || { log_msg "Error: refused fixed version."; finish failure invalid-version; }
    FIXED="$RAW_FIXED"
fi

# Upgrading the agent from inside one of its own active responses stops the agent half way.
case "$PKG" in wazuh-agent|wazuh-manager) log_msg "Error: the Wazuh agent is never upgraded by NixGuard patching."; finish failure protected-package ;; esac

OS_IDS=$(. "$R/etc/os-release" 2>/dev/null; echo " ${ID:-} ${ID_LIKE:-} ")
case "$OS_IDS" in *" debian "*|*" ubuntu "*) ;; *) log_msg "Error: patching is only for Debian and Ubuntu so far."; finish failure unsupported-os ;; esac
command -v apt-get >/dev/null 2>&1 && command -v dpkg-query >/dev/null 2>&1 || finish failure unsupported-os

# One NixGuard patch run at a time on this host; a second waits for the first.
LOCK_DIR="$R/var/ossec"; mkdir -p "$LOCK_DIR" 2>/dev/null
exec 9>"$LOCK_DIR/nixguard-patch.lock" || finish failure busy
flock -w 600 9 || { log_msg "Another NixGuard patch run is still going."; finish failure busy; }

BEFORE=$(installed_version)
[ -n "$BEFORE" ] || { log_msg "$PKG is not installed; patching never installs software."; finish failure not-installed; }
if [ -n "$FIXED" ] && at_least "$BEFORE" "$FIXED"; then
    VERSION="$BEFORE"; log_msg "$PKG $BEFORE is already at or above $FIXED."; finish success already-patched
fi
if apt-mark showhold 2>/dev/null | grep -Fxq "$PKG"; then
    VERSION="$BEFORE"; log_msg "$PKG is on hold (apt-mark hold); a person must release it."; finish failure held
fi

log_msg "$OP $PKG (installed $BEFORE${FIXED:+, fixed in $FIXED})."
kb=$(free_kb)
if [ -n "$kb" ] && [ "$kb" -lt "$MIN_FREE_KB" ]; then
    handle_failure "You don't have enough free space in /var/cache/apt/archives/."
fi

UPDATE_OUT=""
for attempt in $(seq 1 12); do
    UPDATE_OUT=$(apt_noninteractive apt-get update -q); rc=$?
    # apt-get update exits 0 when only some sources fail; a signature problem is still worth naming later.
    if [ "$rc" -ne 0 ]; then handle_failure "$UPDATE_OUT"; continue; fi
    OUT=$(apt_noninteractive apt-get install --only-upgrade --no-remove -y "${APT_OPTS[@]}" "$PKG"); rc=$?
    if [ "$rc" -eq 0 ]; then break; fi
    handle_failure "$OUT"
done
[ "${rc:-1}" -eq 0 ] || { VERSION=$(installed_version); finish failure upgrade-failed; }

VERSION=$(installed_version)
[ -n "$VERSION" ] || { log_msg "$PKG did not read back as installed after the upgrade."; finish failure not-in-effect; }
if [ -n "$FIXED" ] && ! at_least "$VERSION" "$FIXED"; then
    CAND=$(candidate_version)
    if [ -z "$CAND" ] || ! at_least "$CAND" "$FIXED"; then
        # The fix is not in the repositories this host can read. Say why when the index refresh showed it.
        case "$(diagnose "$UPDATE_OUT")" in
            repo-untrusted) finish failure repo-untrusted ;;
            repo-unreachable) finish failure repo-unreachable ;;
        esac
        log_msg "No version of $PKG at or above $FIXED in the configured repositories (newest: ${CAND:-none})."
        finish failure no-fix-available
    fi
    log_msg "$PKG is at $VERSION after the upgrade, below $FIXED."; finish failure not-in-effect
fi

REASON=patched
[ "$VERSION" = "$BEFORE" ] && REASON=already-current
if [ -e "$R/var/run/reboot-required" ] || [ -e "$R/run/reboot-required" ]; then
    REASON="$REASON-reboot-required"
fi
log_msg "$PKG is at $VERSION ($REASON${HEALED:+, healed: $HEALED})."
finish success "$REASON"
