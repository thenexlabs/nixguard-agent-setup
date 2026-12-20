#!/bin/bash
# Wazuh Active Response script: applies or undoes one NixGuard endpoint hardening fix on Linux: Debian and Ubuntu; RHEL,
# Rocky, Alma, CentOS Stream, Fedora and Amazon Linux 2 / 2023; SUSE (SLES, openSUSE Leap and Tumbleweed, SLE Micro);
# Alpine for the fixes that apply there. The OS family comes from /etc/os-release; a fix that does not fit it is refused.
# NixGuard runs it as "!nixguard-harden.sh" with extra_args [apply|undo, <fix id>, <run id>].
#
# It runs only the fixes named in this file, each a fixed change for CIS benchmark checks that Wazuh's Security
# Configuration Assessment (SCA) reports as failed. Nothing from the request reaches a shell: the fix id selects a
# function here, and anything else is refused. Every fix:
#   - saves what it changes, the first time it is applied, under $STATE_DIR/<fix id>/ (file copies, modes, owners,
#     runtime values), so "undo" puts back exactly what was there before NixGuard changed it;
#   - prefers files of its own (60-nixguard-*.conf) over editing system files, and validates before it reloads anything
#     (sshd -t, visudo -c), removing its own file again if validation fails;
#   - reads the change back, so "success" means the setting is in place, not only that a command returned;
#   - writes one result line to active-responses.log (same shape as nixguard-remediate), which the NixGuard manager rules
#     (nixguard_ar_rules.xml, 100914-100917) store and the NixGuard app reads back.
# The SCA score itself changes at the agent's next SCA scan; NixGuard can restart the agent to scan right away.
#
# Tests: tests/linux-harden.test.sh runs every fix against a fake root (NIXGUARD_HARDEN_ROOT) and fake commands.

LOG_FILE="${NIXGUARD_AR_LOG:-/var/ossec/logs/active-responses.log}"
R="${NIXGUARD_HARDEN_ROOT:-}"
STATE_DIR="$R/var/ossec/nixguard-harden"
PREFIX="60-nixguard"

OP=""; FIX=""; RUN_ID=""

log_msg() { echo "$(date '+%Y/%m/%d %H:%M:%S') nixguard-harden: $1" >> "$LOG_FILE"; }

# OP, FIX and RUN_ID are validated (or empty) before this is called; the reason is a fixed word from this file.
emit_result() { # <success|failure> <reason>
    local action="harden" command="add"
    [ "$OP" = "undo" ] && { action="unharden"; command="delete"; }
    echo "$(date '+%Y/%m/%d %H:%M:%S') active-response/bin/nixguard-harden: {\"version\":1,\"command\":\"$command\",\"parameters\":{\"program\":\"nixguard-harden\"},\"nixguard\":{\"action\":\"$action\",\"target\":\"$FIX\",\"run\":\"$RUN_ID\",\"result\":\"$1\",\"reason\":\"$2\"}}" >> "$LOG_FILE"
}
finish() { # <success|failure> <reason>
    emit_result "$1" "$2"
    [ "$1" = "success" ] && exit 0 || exit 1
}

# --- Saving and restoring what a fix changes ---------------------------------------------------------------------
# A file: its bytes, mode and owner, or a note that it did not exist. Saved once; a second apply keeps the original.
save_file() { # <fix> <path>
    local dir="$STATE_DIR/$1/files" key="${2//\//%}"
    mkdir -p "$dir"
    [ -e "$dir/$key.saved" ] && return 0
    if [ -e "$R$2" ] || [ -L "$R$2" ]; then
        cp -a "$R$2" "$dir/$key.orig"
        stat -c '%a %u %g' "$R$2" > "$dir/$key.meta"
    else
        : > "$dir/$key.absent"
    fi
    : > "$dir/$key.saved"
}
restore_files() { # <fix>
    local dir="$STATE_DIR/$1/files" saved key path d
    [ -d "$dir" ] || return 0
    for saved in "$dir"/*.saved; do
        [ -e "$saved" ] || continue
        key=$(basename "$saved" .saved); path="$R${key//%//}"
        if [ -e "$dir/$key.absent" ]; then
            rm -rf "$path"
        elif [ -e "$dir/$key.orig" ] || [ -L "$dir/$key.orig" ]; then
            rm -rf "$path"; cp -a "$dir/$key.orig" "$path"
            # A symlink (SUSE's /etc/issue points into /run) is back as it was; chmod would follow it.
            [ -L "$path" ] && continue
            read -r mode uid gid < "$dir/$key.meta"; chmod "$mode" "$path"; chown "$uid:$gid" "$path" 2>/dev/null
        fi
    done
    # Folders NixGuard created for its own files (deepest first), if they are empty again.
    if [ -e "$dir/created-dirs" ]; then
        while read -r d; do rmdir "$R$d" 2>/dev/null; done < "$dir/created-dirs"
    fi
    return 0
}
# A runtime value (sysctl): saved once, put back on undo.
save_sysctl() { # <fix> <key>
    local dir="$STATE_DIR/$1/sysctl"; mkdir -p "$dir"
    [ -e "$dir/$2" ] || sysctl -n "$2" > "$dir/$2" 2>/dev/null || true
}
restore_sysctl() { # <fix>
    local dir="$STATE_DIR/$1/sysctl" f
    [ -d "$dir" ] || return 0
    for f in "$dir"/*; do [ -e "$f" ] && [ -s "$f" ] && sysctl -q -w "$(basename "$f")=$(cat "$f")" >/dev/null 2>&1; done
    return 0
}
forget() { rm -rf "${STATE_DIR:?}/$1"; }
applied() { [ -e "$STATE_DIR/$1/applied" ]; }
mark_applied() { mkdir -p "$STATE_DIR/$1"; : > "$STATE_DIR/$1/applied"; }

# Rewrites a file in place (cat > keeps its mode and owner): put lines at its top, or take exact lines out again.
prepend_lines() { # <file> <line>...
    local f="$1"; shift
    { printf '%s\n' "$@"; cat "$f"; } > "$f.nixguard.tmp" && cat "$f.nixguard.tmp" > "$f"; rm -f "$f.nixguard.tmp"
}
remove_lines() { # <file> <line>...
    local f="$1" a=(); shift
    for l in "$@"; do a+=(-e "$l"); done
    { grep -vxF "${a[@]}" "$f" || true; } > "$f.nixguard.tmp" && cat "$f.nixguard.tmp" > "$f"; rm -f "$f.nixguard.tmp"
}
# INI-style files (dnf automatic.conf, yum-cron.conf, systemd coredump.conf). ini_get prints a key's value in a section;
# ini_set replaces that key's line, or adds it at the end of the section (and the section, if there is none).
ini_get() { # <file> <section> <key>
    awk -v s="[$2]" -v k="$3" '
        /^[[:space:]]*\[/ { sec = $0; gsub(/[[:space:]]/, "", sec); insec = (sec == s); next }
        insec && $0 ~ "^[[:space:]]*" k "[[:space:]]*=" { v = $0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*$/, "", v); val = v }
        END { print val }' "$1" 2>/dev/null
}
ini_set() { # <file> <section> <key> <value>
    awk -v s="[$2]" -v k="$3" -v v="$4" '
        /^[[:space:]]*\[/ { if (insec && !done) { print k " = " v; done = 1 }
                            sec = $0; gsub(/[[:space:]]/, "", sec); insec = (sec == s); print; next }
        insec && !done && $0 ~ "^[[:space:]]*" k "[[:space:]]*=" { print k " = " v; done = 1; next }
        { print }
        END { if (!done) { if (!insec) print s; print k " = " v } }' "$1" > "$1.nixguard.tmp" \
        && cat "$1.nixguard.tmp" > "$1"; rm -f "$1.nixguard.tmp"
}
is_yes() { case "$(echo "$1" | tr '[:upper:]' '[:lower:]')" in yes|true|1|on) return 0 ;; esac; return 1; }

# Writes a file NixGuard owns (saved first, so undo removes it or puts back what was there).
own_file() { # <fix> <path> <mode> <content>
    save_file "$1" "$2"
    # Folders that do not exist yet (Rocky and Amazon Linux containers have no /etc/modprobe.d) are noted, deepest
    # first, so undo removes them again.
    local d; d=$(dirname "$2")
    while [ "$d" != / ] && [ ! -d "$R$d" ]; do echo "$d" >> "$STATE_DIR/$1/files/created-dirs"; d=$(dirname "$d"); done
    mkdir -p "$(dirname "$R$2")"
    # A symlink is replaced by a file of our own (it was saved as a symlink), never written through.
    [ -L "$R$2" ] && rm -f "$R$2"
    printf '%s\n' "$4" > "$R$2"
    chmod "$3" "$R$2"; chown 0:0 "$R$2" 2>/dev/null
}
sysctl_is() { [ "$(sysctl -n "$1" 2>/dev/null)" = "$2" ]; }
service_cmd() { command -v systemctl >/dev/null 2>&1 && systemctl "$@" >/dev/null 2>&1; }
unit_state() { systemctl is-enabled "$1" 2>/dev/null || true; } # enabled, disabled, masked, ... or nothing
unit_enabled() { unit_state "$1" | grep -qx enabled; }
unit_exists() { local d; for d in /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system; do [ -e "$R$d/$1" ] && return 0; done; return 1; }
# Debian and Ubuntu call the unit ssh, the others sshd; Alpine has OpenRC instead of systemd.
reload_sshd() {
    service_cmd reload ssh || service_cmd reload sshd || { command -v rc-service >/dev/null 2>&1 && rc-service sshd reload >/dev/null 2>&1; }
}

# --- Which OS this is ------------------------------------------------------------------------------------------------
# /etc/os-release is read, never run. OS_FAMILY: debian, rhel (RHEL, Rocky, Alma, CentOS, Fedora, Amazon Linux), suse,
# alpine, or empty (refused).
os_field() { sed -n "s/^$1=//p" "$R/etc/os-release" 2>/dev/null | head -1 | tr -d "\"'" | tr '[:upper:]' '[:lower:]'; }
OS_ID=$(os_field ID); OS_LIKE=$(os_field ID_LIKE); OS_VERSION=$(os_field VERSION_ID)
case " $OS_ID $OS_LIKE " in
    *" alpine "*) OS_FAMILY=alpine ;;
    *" debian "*|*" ubuntu "*) OS_FAMILY=debian ;;
    *" suse "*|*" opensuse "*|*" sles "*) OS_FAMILY=suse ;;
    *" rhel "*|*" fedora "*|*" centos "*|*" amzn "*) OS_FAMILY=rhel ;;
    *) OS_FAMILY="" ;;
esac
# Where the OS's system-wide crypto policy (update-crypto-policies: RHEL 8+, Fedora, Amazon Linux 2023, newer SUSE) sets
# the SSH and TLS algorithms, NixGuard does not override it from a file of its own.
crypto_policies_in_charge() { [ -e "$R/etc/crypto-policies/config" ]; }

# --- Fixes -------------------------------------------------------------------------------------------------------
# Each fix_<id> takes apply|undo|check and returns 0 when done (check: when the setting is in place).

# CIS: packet redirects, ICMP redirects, source routing, martian logging (5 checks). For a host that is not a router.
NET_KEYS="net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.default.send_redirects=0 net.ipv4.conf.all.accept_redirects=0 net.ipv4.conf.default.accept_redirects=0 net.ipv6.conf.all.accept_redirects=0 net.ipv6.conf.default.accept_redirects=0 net.ipv4.conf.all.secure_redirects=0 net.ipv4.conf.default.secure_redirects=0 net.ipv4.conf.all.accept_source_route=0 net.ipv4.conf.default.accept_source_route=0 net.ipv6.conf.all.accept_source_route=0 net.ipv6.conf.default.accept_source_route=0 net.ipv4.conf.all.log_martians=1 net.ipv4.conf.default.log_martians=1"
RP_KEYS="net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.default.rp_filter=1"
sysctl_fix() { # <fix> <file> <keys> <op>
    local kv
    case "$4" in
        apply)
            for kv in $3; do save_sysctl "$1" "${kv%%=*}"; done
            own_file "$1" "$2" 644 "# NixGuard endpoint hardening ($1). Undo it from the NixGuard app.
$(for kv in $3; do echo "${kv%%=*} = ${kv#*=}"; done)"
            for kv in $3; do sysctl -q -w "$kv" >/dev/null 2>&1; done ;;
        undo) restore_files "$1"; restore_sysctl "$1" ;;
        check) for kv in $3; do sysctl_is "${kv%%=*}" "${kv#*=}" || return 1; done ;;
    esac
}
fix_net_redirects() { sysctl_fix net-redirects "/etc/sysctl.d/$PREFIX-network.conf" "$NET_KEYS" "$1"; }
fix_net_rp_filter() { sysctl_fix net-rp-filter "/etc/sysctl.d/$PREFIX-rp-filter.conf" "$RP_KEYS" "$1"; }

# CIS: core dumps restricted (sysctl and limits). Where systemd-coredump is installed (/etc/systemd/coredump.conf), also
# CIS "core dump storage is disabled" and "core dump backtraces are disabled" (RHEL 9 28031-28032, RHEL 8 5039-5040,
# Rocky 9 31533-31534, Alma 9 32535-32536, CentOS Stream 9 39039-39040, Amazon Linux 2023 31035-31036): Storage=none and
# ProcessSizeMax=0 in that file, which is what the checks read. It is saved first and put back on undo.
COREDUMP_CONF="/etc/systemd/coredump.conf"
coredump_conf_ok() {
    [ -e "$R$COREDUMP_CONF" ] || return 0
    [ "$(ini_get "$R$COREDUMP_CONF" Coredump Storage)" = none ] && [ "$(ini_get "$R$COREDUMP_CONF" Coredump ProcessSizeMax)" = 0 ]
}
fix_core_dumps() {
    case "$1" in
        apply)
            if [ -e "$R$COREDUMP_CONF" ] && ! coredump_conf_ok; then
                save_file core-dumps "$COREDUMP_CONF"
                ini_set "$R$COREDUMP_CONF" Coredump Storage none
                ini_set "$R$COREDUMP_CONF" Coredump ProcessSizeMax 0
            fi
            save_sysctl core-dumps fs.suid_dumpable
            own_file core-dumps "/etc/sysctl.d/$PREFIX-coredump.conf" 644 "# NixGuard endpoint hardening (core-dumps).
fs.suid_dumpable = 0"
            own_file core-dumps "/etc/security/limits.d/$PREFIX-coredump.conf" 644 "# NixGuard endpoint hardening (core-dumps).
* hard core 0"
            sysctl -q -w fs.suid_dumpable=0 >/dev/null 2>&1 ;;
        undo) restore_files core-dumps; restore_sysctl core-dumps ;;
        check) sysctl_is fs.suid_dumpable 0 && grep -qE '^\*\s+hard\s+core\s+0' "$R/etc/security/limits.d/$PREFIX-coredump.conf" 2>/dev/null \
                && coredump_conf_ok ;;
    esac
}

# CIS: dccp, tipc, rds and sctp kernel modules not available. Refused while one is loaded: something uses it.
# The CIS policies read the install command back from "modprobe -n -v <module>", and they disagree on it (Wazuh 4.14.1
# ruleset): Ubuntu 24.04 wants "install /bin/false" (35604-35607); RHEL 8 (5092, 5093), Rocky 8, Alma 9, CentOS Stream
# 9, Amazon Linux 2 (20575, 20576) and SLES 15 (21073, 21074) want "install /bin/true"; Rocky 9 takes either.
NET_MODULES="dccp tipc rds sctp"
module_install_cmd() { if [ "$OS_FAMILY" = debian ]; then echo /bin/false; else echo /bin/true; fi; }
fix_kernel_modules() {
    local m content="" cmd
    cmd=$(module_install_cmd)
    case "$1" in
        apply)
            for m in $NET_MODULES; do
                if command -v lsmod >/dev/null 2>&1 && lsmod | grep -qE "^$m\s"; then MODULE_IN_USE="$m"; return 2; fi
            done
            for m in $NET_MODULES; do content="$content
install $m $cmd
blacklist $m"; done
            own_file kernel-modules "/etc/modprobe.d/$PREFIX-net-modules.conf" 644 "# NixGuard endpoint hardening (kernel-modules).$content" ;;
        undo) restore_files kernel-modules ;;
        check) for m in $NET_MODULES; do grep -qxF "install $m $cmd" "$R/etc/modprobe.d/$PREFIX-net-modules.conf" 2>/dev/null || return 1; done ;;
    esac
}

# CIS: /etc/crontab 600 and the cron directories 700, owned by root.
CRON_PATHS="/etc/crontab:600 /etc/cron.hourly:700 /etc/cron.daily:700 /etc/cron.weekly:700 /etc/cron.monthly:700 /etc/cron.d:700"
fix_cron_permissions() {
    local entry path mode
    for entry in $CRON_PATHS; do
        path="${entry%%:*}"; mode="${entry#*:}"
        [ -e "$R$path" ] || continue
        case "$1" in
            apply) save_meta cron-permissions "$path"; chown 0:0 "$R$path" 2>/dev/null; chmod "$mode" "$R$path" ;;
            check) [ "$(stat -c '%a %u %g' "$R$path")" = "$mode 0 0" ] || return 1 ;;
        esac
    done
    [ "$1" = "undo" ] && restore_meta cron-permissions
    return 0
}

# CIS: /etc/ssh/sshd_config 600, owned by root.
fix_sshd_config_permissions() {
    local path=/etc/ssh/sshd_config
    [ -e "$R$path" ] || return 3
    case "$1" in
        apply) save_meta sshd-config-permissions "$path"; chown 0:0 "$R$path" 2>/dev/null; chmod 600 "$R$path" ;;
        undo) restore_meta sshd-config-permissions ;;
        check) [ "$(stat -c '%a %u %g' "$R$path")" = "600 0 0" ] ;;
    esac
}
# Modes and owners only (no file copy): for permission fixes on files other programs keep editing.
save_meta() { # <fix> <path>
    local dir="$STATE_DIR/$1/meta" key="${2//\//%}"; mkdir -p "$dir"
    [ -e "$dir/$key" ] || stat -c '%a %u %g' "$R$2" > "$dir/$key"
}
restore_meta() { # <fix>
    local dir="$STATE_DIR/$1/meta" f path mode uid gid
    [ -d "$dir" ] || return 0
    for f in "$dir"/*; do
        [ -e "$f" ] || continue
        path="$R$(basename "$f" | sed 's|%|/|g')"; [ -e "$path" ] || continue
        read -r mode uid gid < "$f"; chmod "$mode" "$path"; chown "$uid:$gid" "$path" 2>/dev/null
    done
}

# --- sshd drop-ins ----------------------------------------------------------------------------------------------
# Debian 11+, Ubuntu, RHEL 9, Fedora, Amazon Linux 2023 and SUSE read /etc/ssh/sshd_config.d from sshd_config. Where
# sshd_config has no such Include (RHEL 8, Amazon Linux 2), NixGuard puts one line at its top that includes only its own
# drop-ins (00-nixguard-*.conf), and takes that line out again when the last of them is undone. Where /etc/ssh/sshd_config
# does not exist and the OS's own copy (/usr/etc/ssh, openSUSE) reads no drop-ins, it is refused: creating
# /etc/ssh/sshd_config would replace the OS's whole configuration.
SSHD_CONFIG="/etc/ssh/sshd_config"
SSHD_INCLUDE_NOTE="# NixGuard endpoint hardening: reads NixGuard's sshd drop-ins. Undo the sshd fixes from the NixGuard app."
SSHD_INCLUDE_LINE="Include /etc/ssh/sshd_config.d/00-nixguard-*.conf"
sshd_main_config() { local f; for f in "$SSHD_CONFIG" /usr/etc/ssh/sshd_config; do [ -e "$R$f" ] && { echo "$f"; return 0; }; done; return 1; }
sshd_reads_dropins() {
    local f; f=$(sshd_main_config) || return 1
    grep -qiE '^[[:space:]]*Include[[:space:]]+(/etc/ssh/)?sshd_config\.d/(\*|00-nixguard-\*)\.conf' "$R$f"
}
ensure_sshd_include() { # 0 when sshd reads NixGuard's drop-ins (now); 11 when it cannot without replacing the OS's file
    sshd_reads_dropins && return 0
    [ -e "$R$SSHD_CONFIG" ] || return 11
    prepend_lines "$R$SSHD_CONFIG" "$SSHD_INCLUDE_NOTE" "$SSHD_INCLUDE_LINE"
    mkdir -p "$STATE_DIR/_sshd-include"; : > "$STATE_DIR/_sshd-include/added"
}
release_sshd_include() { # takes the Include line out once no NixGuard drop-in is left
    [ -e "$STATE_DIR/_sshd-include/added" ] || return 0
    compgen -G "$R/etc/ssh/sshd_config.d/00-nixguard-*.conf" >/dev/null && return 0
    remove_lines "$R$SSHD_CONFIG" "$SSHD_INCLUDE_NOTE" "$SSHD_INCLUDE_LINE"
    rm -rf "${STATE_DIR:?}/_sshd-include"
}
sshd_dropin() { # <fix> <path> <apply|undo> [content]: writes, validates (sshd -t) and reloads, or takes it all back
    local rc
    case "$3" in
        apply)
            ensure_sshd_include; rc=$?; [ "$rc" = 0 ] || { forget "$1"; return "$rc"; }
            own_file "$1" "$2" 600 "$4"
            if ! sshd -t >/dev/null 2>&1; then restore_files "$1"; forget "$1"; release_sshd_include; return 4; fi
            reload_sshd; true ;;
        undo) restore_files "$1"; release_sshd_include; sshd -t >/dev/null 2>&1 && reload_sshd; true ;;
    esac
}

# CIS: sshd MaxAuthTries, LoginGraceTime, MaxStartups, ClientAlive*. In a drop-in read before the others, validated with
# sshd -t before reload; it never changes who may log in or how.
SSHD_DROPIN="/etc/ssh/sshd_config.d/00-nixguard-hardening.conf"
fix_sshd_limits() {
    command -v sshd >/dev/null 2>&1 || return 3
    case "$1" in
        apply|undo) sshd_dropin sshd-limits "$SSHD_DROPIN" "$1" "# NixGuard endpoint hardening (sshd-limits). Read before the other drop-ins, so these values win.
MaxAuthTries 4
LoginGraceTime 60
MaxStartups 10:30:60
ClientAliveInterval 15
ClientAliveCountMax 3" ;;
        check)
            local t; t=$(sshd -T 2>/dev/null) || return 1
            echo "$t" | grep -qx 'maxauthtries 4' && echo "$t" | grep -qx 'logingracetime 60' && echo "$t" | grep -qx 'maxstartups 10:30:60' \
                && echo "$t" | grep -qx 'clientaliveinterval 15' && echo "$t" | grep -qx 'clientalivecountmax 3' ;;
    esac
}

# CIS: local and remote login banners without OS details.
BANNER="Authorized users only. All activity may be monitored and reported."
# The CIS checks look for \v \r \m \s and the OS's own ID, case-insensitively.
OS_NAMES="debian|ubuntu|red hat|rhel|centos|rocky|almalinux|fedora|amazon|suse|alpine"
[ "${#OS_ID}" -ge 4 ] && [[ "$OS_ID" =~ ^[a-z0-9._-]+$ ]] && OS_NAMES="$OS_NAMES|$OS_ID"
fix_login_banners() {
    case "$1" in
        apply) own_file login-banners /etc/issue 644 "$BANNER"; own_file login-banners /etc/issue.net 644 "$BANNER" ;;
        undo) restore_files login-banners ;;
        check) ! grep -qiE "\\\\[vrms]|$OS_NAMES" "$R/etc/issue" "$R/etc/issue.net" 2>/dev/null && [ -s "$R/etc/issue" ] && [ -s "$R/etc/issue.net" ] ;;
    esac
}

# CIS: automatic error reporting (apport) off.
fix_apport_off() {
    local dir="$STATE_DIR/apport-off"
    case "$1" in
        apply)
            mkdir -p "$dir"
            [ -e "$dir/service" ] || { systemctl is-enabled apport.service 2>/dev/null || true; } > "$dir/service"
            if [ -e "$R/etc/default/apport" ]; then
                save_file apport-off /etc/default/apport
                sed -i 's/^enabled=1/enabled=0/' "$R/etc/default/apport"
            fi
            service_cmd stop apport.service; service_cmd disable apport.service; true ;;
        undo)
            restore_files apport-off
            if grep -qx enabled "$dir/service" 2>/dev/null; then service_cmd enable apport.service; service_cmd start apport.service; fi; true ;;
        check)
            ! grep -qE '^enabled=[1-9]' "$R/etc/default/apport" 2>/dev/null \
                && ! { systemctl is-enabled apport.service 2>/dev/null | grep -qx enabled; } ;;
    esac
}

# CIS: rsyslog creates log files 0640.
fix_rsyslog_file_mode() {
    [ -e "$R/etc/rsyslog.conf" ] || return 3
    case "$1" in
        apply) own_file rsyslog-file-mode "/etc/rsyslog.d/$PREFIX.conf" 644 "# NixGuard endpoint hardening (rsyslog-file-mode).
\$FileCreateMode 0640"
            service_cmd is-active rsyslog && service_cmd restart rsyslog; true ;;
        undo) restore_files rsyslog-file-mode; service_cmd is-active rsyslog && service_cmd restart rsyslog; true ;;
        check) grep -qE "^\\\$FileCreateMode 0640" "$R/etc/rsyslog.d/$PREFIX.conf" 2>/dev/null ;;
    esac
}

# CIS: sudo keeps its own log file. The line goes in /etc/sudoers itself: the CIS policy's rule for /etc/sudoers.d gives
# the file name as "\.*" without "r:", so SCA looks for a file literally named that and only /etc/sudoers can pass
# (lab, 2026-11-13). /etc/sudoers is saved first; if the result does not pass visudo -c it is put back unchanged.
# The path is quoted: the RHEL 8 and 9 and Rocky 9 policies only pass 'Defaults logfile="' (Wazuh 4.14.1); the others
# take either form. An unquoted line that an earlier nixguard-harden wrote is quoted in place.
SUDO_LINE='Defaults logfile="/var/log/sudo.log"'
OLD_SUDO_LINE='Defaults logfile=/var/log/sudo.log'
fix_sudo_logfile() {
    command -v visudo >/dev/null 2>&1 || return 3
    [ -e "$R/etc/sudoers" ] || return 3
    case "$1" in
        apply)
            grep -qxF "$SUDO_LINE" "$R/etc/sudoers" && return 0
            save_file sudo-logfile /etc/sudoers
            if grep -qxF "$OLD_SUDO_LINE" "$R/etc/sudoers"; then
                awk -v old="$OLD_SUDO_LINE" -v new="$SUDO_LINE" '$0 == old { $0 = new } { print }' "$R/etc/sudoers" > "$R/etc/sudoers.nixguard.tmp" \
                    && cat "$R/etc/sudoers.nixguard.tmp" > "$R/etc/sudoers"; rm -f "$R/etc/sudoers.nixguard.tmp"
            else
                printf '\n# NixGuard endpoint hardening (sudo-logfile). Undo it from the NixGuard app.\n%s\n' "$SUDO_LINE" >> "$R/etc/sudoers"
            fi
            if ! visudo -c -q >/dev/null 2>&1; then restore_files sudo-logfile; forget sudo-logfile; return 4; fi ;;
        undo) restore_files sudo-logfile ;;
        check) grep -qxF "$SUDO_LINE" "$R/etc/sudoers" ;;
    esac
}

# CIS: audit rules for administration scope, sudo log, time, network environment, identity, mounts, sessions, logins,
# AppArmor policy, permission and user commands, kernel modules (14 checks). Not the noisy ones (every failed file
# access, every deletion) and never "-e 2", which would make the rules impossible to undo without a reboot.
audit_rules() {
    local uid_min; uid_min=$(awk '/^UID_MIN/ {print $2}' "$R/etc/login.defs" 2>/dev/null); [[ "$uid_min" =~ ^[0-9]+$ ]] || uid_min=1000
    local w p
    echo "# NixGuard endpoint hardening (audit-rules). Undo it from the NixGuard app."
    for p in /etc/sudoers /etc/sudoers.d; do [ -e "$R$p" ] && echo "-w $p -p wa -k scope"; done
    echo "-w /var/log/sudo.log -p wa -k sudo_log_file"
    echo "-a always,exit -F arch=b64 -S adjtimex,settimeofday -k time-change"
    echo "-a always,exit -F arch=b32 -S adjtimex,settimeofday -k time-change"
    echo "-a always,exit -F arch=b64 -S clock_settime -F a0=0x0 -k time-change"
    echo "-a always,exit -F arch=b32 -S clock_settime -F a0=0x0 -k time-change"
    echo "-w /etc/localtime -p wa -k time-change"
    echo "-a always,exit -F arch=b64 -S sethostname,setdomainname -k system-locale"
    echo "-a always,exit -F arch=b32 -S sethostname,setdomainname -k system-locale"
    for p in /etc/issue /etc/issue.net /etc/hosts /etc/networks /etc/network /etc/netplan /etc/sysconfig/network /etc/sysconfig/network-scripts; do [ -e "$R$p" ] && echo "-w $p -p wa -k system-locale"; done
    for p in /etc/group /etc/passwd /etc/gshadow /etc/shadow /etc/security/opasswd /etc/nsswitch.conf /etc/pam.conf /etc/pam.d; do [ -e "$R$p" ] && echo "-w $p -p wa -k identity"; done
    echo "-a always,exit -F arch=b64 -S mount -F auid>=$uid_min -F auid!=unset -k mounts"
    echo "-a always,exit -F arch=b32 -S mount -F auid>=$uid_min -F auid!=unset -k mounts"
    for p in /var/run/utmp /var/log/wtmp /var/log/btmp; do [ -e "$R$p" ] && echo "-w $p -p wa -k session"; done
    [ -e "$R/var/log/lastlog" ] && echo "-w /var/log/lastlog -p wa -k logins"
    # pam_faillock creates /var/run/faillock on the first failed login; audit can watch a path that does not exist yet.
    [ -d "$R/var/run" ] && echo "-w /var/run/faillock -p wa -k logins"
    for p in /etc/apparmor /etc/apparmor.d /etc/selinux /usr/share/selinux; do [ -e "$R$p" ] && echo "-w $p -p wa -k MAC-policy"; done
    for w in /usr/bin/chcon /usr/bin/setfacl /usr/bin/chacl; do [ -e "$R$w" ] && echo "-a always,exit -F path=$w -F perm=x -F auid>=$uid_min -F auid!=unset -k perm_chng"; done
    [ -e "$R/usr/sbin/usermod" ] && echo "-a always,exit -F path=/usr/sbin/usermod -F perm=x -F auid>=$uid_min -F auid!=unset -k usermod"
    [ -e "$R/usr/bin/kmod" ] && echo "-a always,exit -F path=/usr/bin/kmod -F perm=x -F auid>=$uid_min -F auid!=unset -k kernel_modules"
    echo "-a always,exit -F arch=b64 -S init_module,finit_module,delete_module,create_module,query_module -F auid>=$uid_min -F auid!=unset -k kernel_modules"
}
fix_audit_rules() {
    local path="/etc/audit/rules.d/$PREFIX.rules"
    command -v auditctl >/dev/null 2>&1 && command -v augenrules >/dev/null 2>&1 || return 3
    case "$1" in
        apply)
            # Immutable audit rules ("-e 2") cannot be changed until a reboot.
            auditctl -s 2>/dev/null | grep -qE '^enabled 2' && return 5
            own_file audit-rules "$path" 640 "$(audit_rules)"
            augenrules --load >/dev/null 2>&1 || { restore_files audit-rules; augenrules --load >/dev/null 2>&1; return 4; } ;;
        undo) restore_files audit-rules; augenrules --load >/dev/null 2>&1; true ;;
        check) local l; l=$(auditctl -l 2>/dev/null)
            for k in scope sudo_log_file time-change system-locale identity mounts session MAC-policy perm_chng usermod kernel_modules; do
                echo "$l" | grep -q -- "-k $k\|key=$k" || return 1
            done ;;
    esac
}

# --- Post-quantum readiness (NixGuard PQC readiness SCA policy, sca/sca_pqc_linux.yml) -----------------------------
# Hybrid post-quantum key exchange only: classical X25519 combined with ML-KEM (FIPS 203) or sntrup761, as OpenSSH and
# OpenSSL ship them. NixGuard never brings its own cryptography; these fixes only turn on what the OS already has.

# SSH: the server offers a hybrid post-quantum key exchange first, and no SHA-1 key exchange. The list keeps every other
# algorithm the server offers now, in the same order, so clients that work today keep working (unless they can only do
# SHA-1 key exchange, which OpenSSH itself has disabled by default since 8.x/9.x for most of them).
SSHD_PQ_DROPIN="/etc/ssh/sshd_config.d/00-nixguard-pq-kex.conf"
PQ_KEX="mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com"
SHA1_KEX="diffie-hellman-group1-sha1 diffie-hellman-group14-sha1 diffie-hellman-group-exchange-sha1"
pq_kex_list() { # prints the KexAlgorithms value, or returns 1 when this OpenSSH has no post-quantum key exchange
    local supported current a list="" seen=" "
    supported=$(ssh -Q kex 2>/dev/null) || return 1
    current=$(sshd -T 2>/dev/null | awk '$1=="kexalgorithms"{print $2}' | tr ',' ' ')
    for a in $PQ_KEX; do
        echo "$supported" | grep -qx "$a" || continue
        list="$list,$a"; seen="$seen$a "
    done
    [ -n "$list" ] || return 1
    for a in $current; do
        case "$seen" in *" $a "*) continue ;; esac
        case " $SHA1_KEX " in *" $a "*) continue ;; esac
        list="$list,$a"; seen="$seen$a "
    done
    echo "${list#,}"
}
pq_kex_in_effect() {
    local kex; kex=$(sshd -T 2>/dev/null | awk '$1=="kexalgorithms"{print $2}')
    case "$kex" in mlkem768x25519-sha256*|sntrup761x25519-sha512*) ;; *) return 1 ;; esac
    for a in $SHA1_KEX; do case ",$kex," in *",$a,"*) return 1 ;; esac; done
}
fix_ssh_pq_kex() {
    command -v sshd >/dev/null 2>&1 && command -v ssh >/dev/null 2>&1 || return 3
    case "$1" in
        apply)
            crypto_policies_in_charge && return 12
            local list; list=$(pq_kex_list) || return 6
            sshd_dropin ssh-pq-kex "$SSHD_PQ_DROPIN" apply "# NixGuard post-quantum readiness (ssh-pq-kex). Undo it from the NixGuard app.
# Hybrid post-quantum key exchange first; the server's other algorithms follow in their old order, without SHA-1.
KexAlgorithms $list" ;;
        undo) sshd_dropin ssh-pq-kex "$SSHD_PQ_DROPIN" undo ;;
        check) pq_kex_in_effect ;;
    esac
}

# TLS: the system OpenSSL configuration accepts the hybrid group X25519MLKEM768. OpenSSL 3.5 and later offer and prefer
# it by default; this fix only matters where /etc/ssl/openssl.cnf pins a Groups (or Curves) list without it, and puts
# X25519MLKEM768 at the front of that list. Programs read the file when they start, so a TLS server uses the hybrid
# group after its next restart; the fix restarts nothing. The read-back is a real TLS 1.3 handshake on 127.0.0.1 with
# a throwaway certificate, offering only X25519MLKEM768, so "applied" means this host's OpenSSL negotiates it.
OPENSSL_CNF="/etc/ssl/openssl.cnf"
openssl_has_mlkem() { command -v openssl >/dev/null 2>&1 && openssl list -kem-algorithms 2>/dev/null | grep -qiE 'ML-?KEM-?768'; }
tls_negotiates_mlkem() {
    local d port pid out
    d=$(mktemp -d 2>/dev/null) || return 1
    if ! OPENSSL_CONF="$R$OPENSSL_CNF" openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=nixguard-pqc-check \
            -keyout "$d/key.pem" -out "$d/cert.pem" >/dev/null 2>&1; then rm -rf "$d"; return 1; fi
    port=$((20000 + RANDOM % 20000))
    OPENSSL_CONF="$R$OPENSSL_CNF" openssl s_server -accept "127.0.0.1:$port" -cert "$d/cert.pem" -key "$d/key.pem" -tls1_3 -naccept 1 -quiet </dev/null >/dev/null 2>&1 &
    pid=$!
    sleep 1
    out=$(OPENSSL_CONF="$R$OPENSSL_CNF" timeout 5 openssl s_client -connect "127.0.0.1:$port" -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1)
    kill "$pid" >/dev/null 2>&1; wait "$pid" 2>/dev/null; rm -rf "$d"
    echo "$out" | grep -qE 'Negotiated TLS1\.3 group: X25519MLKEM768|Server Temp Key: X25519MLKEM768'
}
fix_tls_pq_groups() {
    case "$1" in
        apply)
            command -v openssl >/dev/null 2>&1 || return 3
            crypto_policies_in_charge && return 12
            openssl_has_mlkem || return 6
            [ -e "$R$OPENSSL_CNF" ] || return 0
            grep -qiE '^[[:space:]]*(Groups|Curves)[[:space:]]*=' "$R$OPENSSL_CNF" || return 0
            grep -iE '^[[:space:]]*(Groups|Curves)[[:space:]]*=' "$R$OPENSSL_CNF" | grep -qv 'X25519MLKEM768' || return 0
            save_file tls-pq-groups "$OPENSSL_CNF"
            sed -i -E '/X25519MLKEM768/! s/^([[:space:]]*)(Groups|Curves)([[:space:]]*=[[:space:]]*)/\1\2\3X25519MLKEM768:/I' "$R$OPENSSL_CNF"
            if ! tls_negotiates_mlkem; then restore_files tls-pq-groups; forget tls-pq-groups; return 4; fi ;;
        undo) restore_files tls-pq-groups ;;
        check) tls_negotiates_mlkem ;;
    esac
}

# --- Self-fixing basics (SOC 2 and CIS): host firewall, automatic security updates, idle shell timeout, SSH banner ----

# CIS "ufw service is enabled", "ufw loopback traffic is configured"; SOC 2 "A host-based firewall is enabled and active".
# Turns ufw on without cutting anything off: before it is enabled, every port that is listening on a non-loopback address
# right now (ss -lntu) gets an allow rule, so every service that answers today still answers. Refused when another
# firewall manager (firewalld, nftables, netfilter-persistent) is in charge, or when the listening ports cannot be read.
# When ufw is already on, only the loopback rules are added. The default policies in /etc/default/ufw are left as they are. Undo puts ufw's rule files back and turns ufw off again
# if it was off.
UFW_FILES="/etc/ufw/user.rules /etc/ufw/user6.rules /etc/ufw/ufw.conf"
# IPv6 rules only where ufw is set to manage IPv6 and the kernel has it (a host or container without IPv6 has no
# /proc/net/if_inet6, and ufw refuses IPv6 rules there).
ufw_ipv6() { grep -qiE '^IPV6=yes' "$R/etc/default/ufw" 2>/dev/null && [ -e "$R/proc/net/if_inet6" ]; }
listening_ports() { # prints "<port>/<tcp|udp>" for every port listening on a non-loopback address; fails if ss fails
    local out; out=$(ss -H -lntu 2>/dev/null) || return 1
    echo "$out" | awk '{ proto=$1; addr=$5; n=split(addr, a, ":"); port=a[n]; host=substr(addr, 1, length(addr)-length(port)-1)
        if (proto != "tcp" && proto != "udp") next
        if (host ~ /^127\./ || host == "[::1]" || host ~ /%lo$/ || host ~ /%lo\]$/) next
        if (port ~ /^[0-9]+$/ && port > 0 && port < 65536) print port "/" proto }' | sort -u
}
firewall_in_effect() {
    local v; v=$(ufw status verbose 2>/dev/null) || return 1
    echo "$v" | grep -qE '^Status:[[:space:]]+active' || return 1
    systemctl is-enabled ufw.service 2>/dev/null | grep -qx enabled || return 1
    echo "$v" | grep -qE 'Anywhere on lo[[:space:]]+ALLOW IN[[:space:]]+Anywhere' || return 1
    echo "$v" | grep -qE 'Anywhere[[:space:]]+DENY IN[[:space:]]+127\.0\.0\.0/8' || return 1
    echo "$v" | grep -qE 'Anywhere[[:space:]]+ALLOW OUT[[:space:]]+Anywhere on lo' || return 1
    if ufw_ipv6; then
        echo "$v" | grep -qE 'Anywhere \(v6\) on lo[[:space:]]+ALLOW IN[[:space:]]+Anywhere \(v6\)' || return 1
        echo "$v" | grep -qE 'Anywhere \(v6\)[[:space:]]+DENY IN[[:space:]]+::1' || return 1
    fi
    # Every port that was listening when NixGuard turned ufw on is still allowed.
    [ -e "$STATE_DIR/host-firewall/ports" ] || return 0
    local p; while read -r p; do
        [ -n "$p" ] || continue
        echo "$v" | grep -qE "^${p}[[:space:]]+ALLOW IN" || return 1
    done < "$STATE_DIR/host-firewall/ports"
    return 0
}
firewall_take_back() { fix_host_firewall undo; forget host-firewall; }
fix_host_firewall() { if [ "$OS_FAMILY" = debian ]; then ufw_firewall "$1"; else firewalld_firewall "$1"; fi; }
other_firewall_active() { # <service>...: prints the first one that is active
    local f; for f in "$@"; do systemctl is-active "$f" 2>/dev/null | grep -qx active && { echo "$f"; return 0; }; done; return 1
}
ufw_firewall() {
    local dir="$STATE_DIR/host-firewall" f p
    case "$1" in
        apply)
            command -v ufw >/dev/null 2>&1 || return 3
            OTHER_FIREWALL=$(other_firewall_active firewalld nftables netfilter-persistent) && return 7
            mkdir -p "$dir"
            [ -e "$dir/was-active" ] || { ufw status 2>/dev/null | grep -qE '^Status:[[:space:]]+active' && echo yes || echo no; } > "$dir/was-active"
            # Ports are opened only when ufw is off now. When it is already on, its rules are the owner's choice: a
            # service it blocks stays blocked, and only the loopback rules are added.
            if [ ! -e "$dir/ports" ]; then
                if grep -qx no "$dir/was-active"; then
                    { command -v ss >/dev/null 2>&1 && listening_ports > "$dir/ports.new"; } || { forget host-firewall; return 8; }
                else
                    : > "$dir/ports.new"
                fi
                mv "$dir/ports.new" "$dir/ports"
            fi
            [ -e "$dir/service" ] || { systemctl is-enabled ufw.service 2>/dev/null || true; } > "$dir/service"
            for f in $UFW_FILES; do save_file host-firewall "$f"; done
            # Any step ufw refuses: put everything back as it was, and report it.
            if ! { ufw allow in on lo && ufw allow out on lo && ufw deny in from 127.0.0.0/8; } >/dev/null 2>&1; then
                firewall_take_back; return 4
            fi
            if ufw_ipv6; then ufw deny in from ::1 >/dev/null 2>&1 || { firewall_take_back; return 4; }; fi
            while read -r p; do
                [ -n "$p" ] || continue
                ufw allow "$p" comment nixguard >/dev/null 2>&1 || { firewall_take_back; return 4; }
            done < "$dir/ports"
            ufw --force enable >/dev/null 2>&1 || { firewall_take_back; return 4; }
            service_cmd enable ufw.service; true ;;
        undo)
            grep -qx no "$dir/was-active" 2>/dev/null && ufw --force disable >/dev/null 2>&1
            restore_files host-firewall
            grep -qx yes "$dir/was-active" 2>/dev/null && ufw reload >/dev/null 2>&1
            grep -qx disabled "$dir/service" 2>/dev/null && service_cmd disable ufw.service; true ;;
        check) firewall_in_effect ;;
    esac
}

# RHEL family, Amazon Linux and SUSE: firewalld (CIS "firewalld service enabled and running": RHEL 8 5097, CentOS
# Stream 9 39095, Amazon Linux 2 20580, SLES 15 21077; SOC 2 2003). Same rule as ufw: when firewalld is off, every port
# listening on a non-loopback address right now is added to the default zone with firewall-offline-cmd before firewalld
# starts, and to every other zone that is active once it runs, so every service that answers today still answers; each
# port is then read back in every active zone, and if any is missing everything is put back. When firewalld is already
# running its zones are the owner's: nothing is opened, and only its start at boot is turned on if it was off. Refused
# with "other-firewall" while ufw, nftables, iptables or SuSEfirewall2 is in charge, or while Docker runs (starting
# firewalld under Docker can cut containers off), and with "not-installed" without firewalld (Amazon Linux 2 has none
# by default). Undo stops firewalld again if it was off and puts /etc/firewalld back as it was.
FIREWALLD_DIR="/etc/firewalld"
firewalld_running() { firewall-cmd --state 2>/dev/null | grep -qx running; }
firewalld_zones() { # the default zone and every active zone, one per line
    { firewall-cmd --get-default-zone; firewall-cmd --get-active-zones | grep -vE '^[[:space:]]'; } 2>/dev/null \
        | grep -xE '[A-Za-z0-9_-]+' | sort -u
}
firewalld_in_effect() {
    firewalld_running && unit_enabled firewalld.service || return 1
    [ -e "$STATE_DIR/host-firewall/ports" ] || return 0
    local p z zones; zones=$(firewalld_zones)
    while read -r p; do
        [ -n "$p" ] || continue
        for z in $zones; do firewall-cmd --zone="$z" --query-port="$p" >/dev/null 2>&1 || return 1; done
    done < "$STATE_DIR/host-firewall/ports"
    return 0
}
firewalld_firewall() {
    local dir="$STATE_DIR/host-firewall" p z default
    case "$1" in
        apply)
            command -v firewall-cmd >/dev/null 2>&1 && command -v firewall-offline-cmd >/dev/null 2>&1 && command -v systemctl >/dev/null 2>&1 || return 3
            OTHER_FIREWALL=$(other_firewall_active ufw nftables iptables ip6tables SuSEfirewall2) && return 7
            mkdir -p "$dir"
            [ -e "$dir/was-active" ] || { firewalld_running && echo yes || echo no; } > "$dir/was-active"
            if grep -qx no "$dir/was-active"; then
                OTHER_FIREWALL=$(other_firewall_active docker) && { forget host-firewall; return 7; }
            fi
            if [ ! -e "$dir/ports" ]; then
                if grep -qx no "$dir/was-active"; then
                    { command -v ss >/dev/null 2>&1 && listening_ports > "$dir/ports.new"; } || { forget host-firewall; return 8; }
                else
                    : > "$dir/ports.new"
                fi
                mv "$dir/ports.new" "$dir/ports"
            fi
            [ -e "$dir/service" ] || unit_state firewalld.service > "$dir/service"
            grep -qx masked "$dir/service" && { forget host-firewall; return 9; }
            save_file host-firewall "$FIREWALLD_DIR"
            if grep -qx yes "$dir/was-active"; then service_cmd enable firewalld.service; return 0; fi
            while read -r p; do
                [ -n "$p" ] || continue
                firewall-offline-cmd --add-port="$p" >/dev/null 2>&1 || { firewall_take_back; return 4; }
            done < "$dir/ports"
            service_cmd enable --now firewalld.service || { firewall_take_back; return 4; }
            for _ in 1 2 3 4 5 6 7 8 9 10; do firewalld_running && break; sleep 1; done
            firewalld_running || { firewall_take_back; return 4; }
            # A zone bound to an interface (NetworkManager's ZONE=) other than the default one gets the same ports.
            default=$(firewall-cmd --get-default-zone 2>/dev/null)
            for z in $(firewalld_zones); do
                [ "$z" = "$default" ] && continue
                while read -r p; do
                    [ -n "$p" ] || continue
                    { firewall-cmd --permanent --zone="$z" --add-port="$p" && firewall-cmd --zone="$z" --add-port="$p"; } >/dev/null 2>&1 \
                        || { firewall_take_back; return 4; }
                done < "$dir/ports"
            done
            firewalld_in_effect || { firewall_take_back; return 4; } ;;
        undo)
            grep -qx no "$dir/was-active" 2>/dev/null && service_cmd stop firewalld.service
            restore_files host-firewall
            grep -qx yes "$dir/was-active" 2>/dev/null && firewall-cmd --reload >/dev/null 2>&1
            grep -qx disabled "$dir/service" 2>/dev/null && service_cmd disable firewalld.service; true ;;
        check) firewalld_in_effect ;;
    esac
}

# SOC 2 "Automatic security updates are enabled" (sca/sca_soc2_linux.yml 2008). Turns on the OS's own unattended-upgrades
# in a file of its own; which updates it installs stays the OS's choice (security updates only, by default on Debian and
# Ubuntu), and it never reboots unless unattended-upgrades is already set to. Never installs a package: refused when
# unattended-upgrades is not installed. If another apt setting (a later apt.conf.d file, or APT::Periodic::Enable "0")
# or a masked apt timer keeps it off, nothing is left changed and the reason is "set-elsewhere".
AUTO_UPGRADES_FILE="/etc/apt/apt.conf.d/60-nixguard-auto-upgrades"
APT_TIMERS="apt-daily.timer apt-daily-upgrade.timer"
apt_periodic_on() { # <key>: apt-config's value for APT::Periodic::<key> is "1" (or a period such as "always")
    local v; v=$(apt-config shell V "APT::Periodic::$1" 2>/dev/null | sed -n "s/^V='\(.*\)'$/\1/p")
    [ -n "$v" ] && [ "$v" != "0" ]
}
apt_periodic_enabled() { # APT::Periodic::Enable is unset (on) or not "0"
    ! apt-config shell V APT::Periodic::Enable 2>/dev/null | grep -qx "V='0'"
}
auto_updates_in_effect() {
    apt_periodic_enabled && apt_periodic_on Update-Package-Lists && apt_periodic_on Unattended-Upgrade || return 1
    command -v systemctl >/dev/null 2>&1 || return 0
    local t; for t in $APT_TIMERS; do systemctl is-enabled "$t" 2>/dev/null | grep -qx enabled || return 1; done
}
fix_auto_updates() {
    # Outside Debian the updater runs from a systemd timer or service: without systemd there is nothing to turn on.
    [ "$OS_FAMILY" = debian ] || [ "$1" != apply ] || command -v systemctl >/dev/null 2>&1 || return 3
    case "$OS_FAMILY" in
        debian) apt_auto_updates "$1" ;;
        suse) zypper_auto_updates "$1" ;;
        rhel) if [ "$OS_ID" = amzn ] && [ "$OS_VERSION" = 2 ]; then yum_cron_auto_updates "$1"; else dnf_auto_updates "$1"; fi ;;
    esac
}
apt_auto_updates() {
    local dir="$STATE_DIR/auto-updates" t
    case "$1" in
        apply)
            command -v apt-config >/dev/null 2>&1 && command -v unattended-upgrade >/dev/null 2>&1 || return 3
            # APT::Periodic::Enable "0" turns every periodic apt job off: someone chose that, so leave it to them.
            apt_periodic_enabled || return 9
            mkdir -p "$dir"
            for t in $APT_TIMERS; do
                [ -e "$dir/$t" ] || { systemctl is-enabled "$t" 2>/dev/null || true; } > "$dir/$t"
                grep -qx masked "$dir/$t" && { forget auto-updates; return 9; }
            done
            own_file auto-updates "$AUTO_UPGRADES_FILE" 644 "// NixGuard endpoint hardening (auto-updates). Undo it from the NixGuard app.
// Turns on the OS's own unattended-upgrades; what it installs is set in 50unattended-upgrades.
APT::Periodic::Update-Package-Lists \"1\";
APT::Periodic::Unattended-Upgrade \"1\";"
            # A later apt.conf.d file that sets either to 0 wins: take ours back and say so.
            if ! { apt_periodic_on Update-Package-Lists && apt_periodic_on Unattended-Upgrade; }; then
                restore_files auto-updates; forget auto-updates; return 9
            fi
            for t in $APT_TIMERS; do grep -qx disabled "$dir/$t" && service_cmd enable --now "$t"; done; true ;;
        undo)
            restore_files auto-updates
            for t in $APT_TIMERS; do grep -qx disabled "$dir/$t" 2>/dev/null && service_cmd disable --now "$t"; done; true ;;
        check) auto_updates_in_effect ;;
    esac
}

# Turns a unit on at boot (and starts it) if it is off, after saving whether it was; "set-elsewhere" if it is masked.
enable_unit_saved() { # <fix> <unit>
    local f="$STATE_DIR/$1/unit.$2"; mkdir -p "$STATE_DIR/$1"
    [ -e "$f" ] || unit_state "$2" > "$f"
    grep -qx masked "$f" && return 9
    grep -qx enabled "$f" || service_cmd enable --now "$2"
    return 0
}
restore_units() { # <fix>: turns off again what enable_unit_saved turned on
    local f; for f in "$STATE_DIR/$1"/unit.*; do
        [ -e "$f" ] || continue
        grep -qx enabled "$f" || service_cmd disable --now "${f##*/unit.}"
    done; true
}

# RHEL, Rocky, Alma, Fedora and Amazon Linux 2023: dnf-automatic, the OS's own unattended updater (SOC 2 2008). Its
# /etc/dnf/automatic.conf is saved, then apply_updates = yes and, unless it already installed updates, upgrade_type =
# security, so it installs security updates only; dnf-automatic.timer is turned on. Reboots stay as that file says
# (never, by default). Never installs a package: "not-installed" without dnf-automatic. Refused with
# "no-security-errata" on CentOS Stream and CentOS, whose repositories publish no security advisories (a security-only
# update would install nothing), and with "release-locked" on Amazon Linux 2023 while its repository is locked to one
# release (the default: new fixes come in new releases, so nothing would ever be installed); set releasever=latest first.
DNF_AUTO_CONF="/etc/dnf/automatic.conf"
DNF5_AUTO_DEFAULTS="/usr/share/dnf5/dnf5-plugins/automatic.conf"
al2023_release_locked() {
    [ "$OS_ID" = amzn ] && [ "$OS_VERSION" = 2023 ] || return 1
    grep -qx latest "$R/etc/dnf/vars/releasever" 2>/dev/null && return 1
    grep -qE '^[[:space:]]*releasever[[:space:]]*=[[:space:]]*latest[[:space:]]*$' "$R/etc/dnf/dnf.conf" 2>/dev/null && return 1
    return 0
}
dnf_auto_in_effect() {
    unit_enabled dnf-automatic-install.timer && return 0
    unit_enabled dnf-automatic.timer && is_yes "$(ini_get "$R$DNF_AUTO_CONF" commands apply_updates)"
}
dnf_auto_updates() {
    case "$1" in
        apply)
            unit_exists dnf-automatic.timer || return 3
            [ -e "$R$DNF_AUTO_CONF" ] || [ -e "$R$DNF5_AUTO_DEFAULTS" ] || return 3
            [ "$OS_ID" = centos ] && return 13
            al2023_release_locked && return 14
            unit_state dnf-automatic.timer | grep -qx masked && return 9
            if [ -e "$R$DNF_AUTO_CONF" ]; then
                save_file auto-updates "$DNF_AUTO_CONF"
                if ! is_yes "$(ini_get "$R$DNF_AUTO_CONF" commands apply_updates)"; then
                    case "$(ini_get "$R$DNF_AUTO_CONF" commands upgrade_type)" in ""|default) ini_set "$R$DNF_AUTO_CONF" commands upgrade_type security ;; esac
                    ini_set "$R$DNF_AUTO_CONF" commands apply_updates yes
                fi
            else
                # dnf5 (Fedora 41+) keeps its defaults in /usr/share; a file in /etc overrides them.
                own_file auto-updates "$DNF_AUTO_CONF" 644 "# NixGuard endpoint hardening (auto-updates). Undo it from the NixGuard app.
[commands]
upgrade_type = security
apply_updates = yes"
            fi
            enable_unit_saved auto-updates dnf-automatic.timer ;;
        undo) restore_units auto-updates; restore_files auto-updates ;;
        check) dnf_auto_in_effect ;;
    esac
}

# Amazon Linux 2: yum-cron. /etc/yum/yum-cron.conf is saved, then apply_updates = yes and, unless it already installed
# updates, update_cmd = security; yum-cron.service is turned on. Never installs a package ("not-installed" without it).
YUM_CRON_CONF="/etc/yum/yum-cron.conf"
yum_cron_auto_updates() {
    case "$1" in
        apply)
            command -v yum-cron >/dev/null 2>&1 && [ -e "$R$YUM_CRON_CONF" ] || return 3
            unit_state yum-cron.service | grep -qx masked && return 9
            save_file auto-updates "$YUM_CRON_CONF"
            if ! is_yes "$(ini_get "$R$YUM_CRON_CONF" commands apply_updates)"; then
                case "$(ini_get "$R$YUM_CRON_CONF" commands update_cmd)" in ""|default) ini_set "$R$YUM_CRON_CONF" commands update_cmd security ;; esac
                ini_set "$R$YUM_CRON_CONF" commands apply_updates yes
            fi
            enable_unit_saved auto-updates yum-cron.service ;;
        undo) restore_units auto-updates; restore_files auto-updates ;;
        check) unit_enabled yum-cron.service && is_yes "$(ini_get "$R$YUM_CRON_CONF" commands apply_updates)" ;;
    esac
}

# SUSE. SLE Micro and openSUSE MicroOS (transactional systems): their own transactional-update.timer is turned on if it
# is off; updates take effect at the next reboot, which stays the OS's choice (rebootmgr). SLES and openSUSE Leap or
# Tumbleweed: a timer of NixGuard's own runs "zypper --non-interactive patch --category security" once a day; zypper
# skips any patch that needs a person (a licence, an interactive message), and it never reboots. Already in place when
# transactional-update.timer, os-update.timer or a YaST online-update cron job is on.
ZYPPER_UNIT="nixguard-security-patch"
suse_transactional() { case "$OS_ID" in *microos*|sle-micro|sl-micro) return 0 ;; esac; return 1; }
suse_auto_in_effect() {
    local t; for t in transactional-update.timer os-update.timer "$ZYPPER_UNIT.timer"; do unit_enabled "$t" && return 0; done
    compgen -G "$R/etc/cron.*/opensuse.org-online_update" >/dev/null
}
zypper_auto_updates() {
    case "$1" in
        apply)
            if suse_transactional; then
                unit_exists transactional-update.timer || return 3
                enable_unit_saved auto-updates transactional-update.timer || { forget auto-updates; return 9; }
                return 0
            fi
            command -v zypper >/dev/null 2>&1 || return 3
            own_file auto-updates "/etc/systemd/system/$ZYPPER_UNIT.service" 644 "# NixGuard endpoint hardening (auto-updates). Undo it from the NixGuard app.
[Unit]
Description=NixGuard: install security patches (zypper patch --category security)
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/zypper --non-interactive patch --category security"
            own_file auto-updates "/etc/systemd/system/$ZYPPER_UNIT.timer" 644 "# NixGuard endpoint hardening (auto-updates). Undo it from the NixGuard app.
[Unit]
Description=NixGuard: install security patches daily

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target"
            service_cmd daemon-reload
            : > "$STATE_DIR/auto-updates/unit.$ZYPPER_UNIT.timer"
            service_cmd enable --now "$ZYPPER_UNIT.timer"; true ;;
        undo) restore_units auto-updates; restore_files auto-updates; service_cmd daemon-reload; true ;;
        check) suse_auto_in_effect ;;
    esac
}

# CIS "default user shell timeout is configured": interactive shells idle at the prompt for 15 minutes close
# (TMOUT=900, readonly, exported, in a profile.d file of its own). A running program is never interrupted. Refused with
# "set-elsewhere" when another file already makes TMOUT read-only: ours could not take effect.
TMOUT_FILE="/etc/profile.d/60-nixguard-tmout.sh"
shell_profiles() { # the files the CIS check reads, ours included
    local f; for f in "$R/etc/bashrc" "$R/etc/profile" "$R"/etc/profile.d/*.sh; do [ -f "$f" ] && echo "$f"; done
}
fix_shell_timeout() {
    case "$1" in
        apply)
            local f; while read -r f; do
                [ "$f" = "$R$TMOUT_FILE" ] && continue
                grep -qE '^[[:space:]]*(readonly|declare[[:space:]]+-[a-z]*r[a-z]*|typeset[[:space:]]+-[a-z]*r[a-z]*)[[:space:]]+TMOUT' "$f" && return 9
            done < <(shell_profiles)
            own_file shell-timeout "$TMOUT_FILE" 644 "# NixGuard endpoint hardening (shell-timeout). Undo it from the NixGuard app.
# Interactive shells idle at the prompt for 15 minutes close. Running programs are not affected.
TMOUT=900
readonly TMOUT
export TMOUT" ;;
        undo) restore_files shell-timeout ;;
        check)
            local all; all=$(shell_profiles | while read -r f; do cat "$f"; done)
            echo "$all" | grep -oE 'TMOUT[[:space:]]*=[[:space:]]*[0-9]+' | grep -oE '[0-9]+$' | awk '$1 > 0 && $1 <= 900 {ok=1} END {exit !ok}' \
                && echo "$all" | grep -qE 'readonly[[:space:]]+TMOUT' && echo "$all" | grep -qE 'export[[:space:]]+TMOUT' ;;
    esac
}

# CIS "sshd Banner is configured": the SSH server shows /etc/issue.net before login. Refused with "needs-login-banners"
# until /etc/issue.net holds a banner without OS details (the login-banners fix), so SSH never shows the OS version to
# anyone who connects. A drop-in read before the others, checked with sshd -t before reload.
SSHD_BANNER_DROPIN="/etc/ssh/sshd_config.d/00-nixguard-banner.conf"
fix_sshd_banner() {
    command -v sshd >/dev/null 2>&1 || return 3
    case "$1" in
        apply)
            fix_login_banners check || return 10
            sshd_dropin sshd-banner "$SSHD_BANNER_DROPIN" apply "# NixGuard endpoint hardening (sshd-banner). Undo it from the NixGuard app.
Banner /etc/issue.net" ;;
        undo) sshd_dropin sshd-banner "$SSHD_BANNER_DROPIN" undo ;;
        check) sshd -T 2>/dev/null | grep -qx 'banner /etc/issue.net' ;;
    esac
}

# CIS "sshd PermitRootLogin is disabled" (Ubuntu 24.04 35659, Debian 12 33173, RHEL 9 28115, RHEL 8 5170, Rocky 9 31624,
# Alma 9 32646, CentOS Stream 9 39165, Amazon Linux 2 20643, Amazon Linux 2023 31139, SLES 15 21134; SOC 2 2002).
# Root can no longer log in over SSH. Refused with "no-other-admin" unless another way to run commands as root over SSH
# exists, read from this host's own files: a user with a login shell (not root) whom sudoers lets run any command (by
# name, or through a group such as sudo or wheel), who can log in over SSH (a key in ~/.ssh/authorized_keys, or a password
# while sshd allows passwords), and who can then use sudo (NOPASSWD, or a password of their own). Also refused while sshd
# has an AllowUsers, AllowGroups, DenyUsers or DenyGroups list: NixGuard does not guess who those let in.
# The CIS and SOC 2 checks read /etc/ssh/sshd_config itself, so "PermitRootLogin no" goes at its top (sshd uses the first
# value it reads) with a comment line; undo takes exactly those two lines out. Where only the OS's copy in /usr/etc
# exists (openSUSE), a drop-in instead. Checked with sshd -t before reload; sessions already open are not cut.
ROOT_LOGIN_NOTE="# NixGuard endpoint hardening (ssh-root-login). Undo it from the NixGuard app."
ROOT_LOGIN_LINE="PermitRootLogin no"
ROOT_LOGIN_DROPIN="/etc/ssh/sshd_config.d/00-nixguard-root-login.conf"
ADMIN_USER=""
sudo_rules() { # prints "<user or %group> <nopasswd|passwd>" for every sudoers rule that allows any command as anyone
    cat "$R/etc/sudoers" "$R"/etc/sudoers.d/* 2>/dev/null | sed 's/#.*//' \
        | grep -E '^[[:space:]]*%?[A-Za-z0-9_.-]+[[:space:]]+ALL[[:space:]]*=[[:space:]]*(\(ALL(:ALL)?\)[[:space:]]*)?(NOPASSWD:[[:space:]]*)?ALL[[:space:]]*$' \
        | awk '{ print $1, (index($0, "NOPASSWD:") ? "nopasswd" : "passwd") }'
}
user_groups() { # <user> <primary gid>: the user's groups, by name
    awk -F: -v u="$1" -v g="$2" '$3 == g { print $1; next } { n = split($4, m, ","); for (i = 1; i <= n; i++) if (m[i] == u) print $1 }' "$R/etc/group" 2>/dev/null
}
password_usable() { # <user>: a password hash that is set and not locked
    local h; h=$(awk -F: -v u="$1" '$1 == u { print $2 }' "$R/etc/shadow" 2>/dev/null)
    [ -n "$h" ] && case "$h" in '!'*|'*'*) return 1 ;; esac
}
admin_path_exists() { # sets ADMIN_USER to the first user who qualifies
    local t rules pw_login=no name uid gid home shell sudo_how g
    t=$(sshd -T 2>/dev/null) || return 1
    echo "$t" | grep -qiE '^(allowusers|allowgroups|denyusers|denygroups)[[:space:]]' && return 1
    echo "$t" | grep -qx 'passwordauthentication yes' && pw_login=yes
    command -v visudo >/dev/null 2>&1 || return 1
    rules=$(sudo_rules); [ -n "$rules" ] || return 1
    local uid_min; uid_min=$(awk '/^UID_MIN/ {print $2}' "$R/etc/login.defs" 2>/dev/null); [[ "$uid_min" =~ ^[0-9]+$ ]] || uid_min=1000
    while IFS=: read -r name _ uid gid _ home shell; do
        { [[ "$uid" =~ ^[0-9]+$ ]] && [ "$uid" -ge "$uid_min" ] && [ "$name" != root ]; } || continue
        case "$shell" in ""|*/nologin|*/false) continue ;; esac
        sudo_how=$(echo "$rules" | awk -v u="$name" '$1 == u { print $2 }')
        for g in $(user_groups "$name" "$gid"); do sudo_how="$sudo_how $(echo "$rules" | awk -v g="%$g" '$1 == g { print $2 }')"; done
        case "$sudo_how" in *[a-z]*) ;; *) continue ;; esac
        # Can become root: without a password, or with a password of their own.
        case "$sudo_how" in *nopasswd*) ;; *) password_usable "$name" || continue ;; esac
        # Can log in over SSH.
        if [ -s "$R$home/.ssh/authorized_keys" ] || { [ "$pw_login" = yes ] && password_usable "$name"; }; then
            ADMIN_USER="$name"; return 0
        fi
    done < "$R/etc/passwd"
    return 1
}
fix_ssh_root_login() {
    command -v sshd >/dev/null 2>&1 || return 3
    sshd_main_config >/dev/null || return 3
    local dir="$STATE_DIR/ssh-root-login"
    case "$1" in
        apply)
            admin_path_exists || return 15
            if [ -e "$R$SSHD_CONFIG" ]; then
                mkdir -p "$dir"
                if [ ! -e "$dir/edited" ]; then prepend_lines "$R$SSHD_CONFIG" "$ROOT_LOGIN_NOTE" "$ROOT_LOGIN_LINE"; : > "$dir/edited"; fi
                if ! sshd -t >/dev/null 2>&1; then fix_ssh_root_login undo; forget ssh-root-login; return 4; fi
                reload_sshd; true
            else
                sshd_dropin ssh-root-login "$ROOT_LOGIN_DROPIN" apply "$ROOT_LOGIN_NOTE
$ROOT_LOGIN_LINE"
            fi ;;
        undo)
            if [ -e "$dir/edited" ]; then
                remove_lines "$R$SSHD_CONFIG" "$ROOT_LOGIN_NOTE" "$ROOT_LOGIN_LINE"; rm -f "$dir/edited"
                sshd -t >/dev/null 2>&1 && reload_sshd; true
            else
                sshd_dropin ssh-root-login "$ROOT_LOGIN_DROPIN" undo
            fi ;;
        check) sshd -T -C user=root,host=localhost,addr=127.0.0.1 2>/dev/null | grep -qx 'permitrootlogin no' ;;
    esac
}

# CIS "permissions on /etc/passwd, /etc/group, /etc/shadow, /etc/gshadow and their backups are configured" (Ubuntu 24.04
# 35761-35768, Debian 12 33287-33294, RHEL 9 28148-28155, RHEL 8 5204-5211, Rocky 9 31656-31663, Alma 9 32677-32684,
# CentOS Stream 9 39195-39202, Amazon Linux 2 20664-20671, Amazon Linux 2023 31171-31179, SLES 15 21157-21162).
# Only ever takes permissions away, and only from files that exist: owner root; /etc/passwd, /etc/group and their "-"
# backups at most 644, group root; the shadow files at most 640 with group root or shadow on Debian, Ubuntu, SUSE and
# Alpine (their password helpers read through the shadow group), and 000, root:root on the RHEL family (as it ships).
# Modes and owners are saved first and put back on undo. A symlink is left alone.
ACCOUNT_FILES="/etc/passwd /etc/passwd- /etc/group /etc/group- /etc/shadow /etc/shadow- /etc/gshadow /etc/gshadow-"
account_rule() { # <path>: prints "<max mode> <gid to set> <allowed gids...>"
    local sg; sg=$(awk -F: '$1 == "shadow" { print $3; exit }' "$R/etc/group" 2>/dev/null)
    # A shadow group kept outside /etc/group (nss-altfiles, /usr/lib/group) is found through NSS on the real host.
    [ -n "$sg" ] || [ -n "$R" ] || sg=$(getent group shadow 2>/dev/null | cut -d: -f3)
    case "$1" in
        /etc/shadow*|/etc/gshadow*)
            if [ "$OS_FAMILY" = rhel ]; then echo "0 0 0"; else echo "640 ${sg:-0} 0 $sg"; fi ;;
        *) echo "644 0 0" ;;
    esac
}
account_file_ok() { # <path>
    local mode uid gid max newgid allowed g; read -r mode uid gid < <(stat -c '%a %u %g' "$R$1"); read -r max newgid allowed <<< "$(account_rule "$1")"
    [ "$uid" = 0 ] && [ $(( 8#$mode & ~8#$max & 8#7777 )) = 0 ] || return 1
    for g in $allowed; do [ "$gid" = "$g" ] && return 0; done; return 1
}
fix_account_file_permissions() {
    local p mode uid gid max newgid allowed g group
    for p in $ACCOUNT_FILES; do
        { [ -e "$R$p" ] && [ ! -L "$R$p" ]; } || continue
        case "$1" in
            apply)
                account_file_ok "$p" && continue
                save_meta account-file-permissions "$p"
                read -r mode uid gid < <(stat -c '%a %u %g' "$R$p"); read -r max newgid allowed <<< "$(account_rule "$p")"
                group="$newgid"; for g in $allowed; do [ "$gid" = "$g" ] && group="$gid"; done
                chown "0:$group" "$R$p" 2>/dev/null
                chmod "$(printf '%o' $(( 8#$mode & 8#$max )))" "$R$p" ;;
            check) account_file_ok "$p" || return 1 ;;
        esac
    done
    [ "$1" = "undo" ] && restore_meta account-file-permissions
    return 0
}

# --- Main ----------------------------------------------------------------------------------------------------------
# Every fix reads and writes files with these; a minimal image without one of them (openSUSE Tumbleweed's container has
# no awk) is refused before anything is read, rather than half-checked.
for tool in awk sed grep stat cp cat mkdir chmod chown; do
    command -v "$tool" >/dev/null 2>&1 || { log_msg "Error: $tool is not installed; nothing was changed."; MISSING_TOOL="$tool"; break; }
done

read -r INPUT_JSON
[ -n "$INPUT_JSON" ] || { log_msg "Error: No input received from stdin."; exit 1; }
log_msg "Raw input received: $INPUT_JSON"
RAW_OP=$(echo "$INPUT_JSON" | jq -r '.parameters.extra_args[0] // empty')
RAW_FIX=$(echo "$INPUT_JSON" | jq -r '.parameters.extra_args[1] // empty')
RAW_RUN=$(echo "$INPUT_JSON" | jq -r '.parameters.extra_args[2] // empty')
[[ "$RAW_RUN" =~ ^ngr-[a-f0-9]{16,32}$ ]] && RUN_ID="$RAW_RUN"
case "$RAW_OP" in apply|undo) OP="$RAW_OP" ;; *) log_msg "Error: refused operation."; finish failure invalid-operation ;; esac

FIXES="net-redirects net-rp-filter core-dumps kernel-modules cron-permissions sshd-config-permissions sshd-limits login-banners apport-off rsyslog-file-mode sudo-logfile audit-rules ssh-pq-kex tls-pq-groups host-firewall auto-updates shell-timeout sshd-banner ssh-root-login account-file-permissions"
case " $FIXES " in *" $RAW_FIX "*) FIX="$RAW_FIX" ;; *) log_msg "Error: refused fix (not one NixGuard knows)."; finish failure unknown-fix ;; esac

# Which fixes fit which OS family (checked before apply; undo always works from what was saved). apport exists only on
# Debian and Ubuntu. Alpine (OpenRC, busybox, no PAM limits, no standard updater, no TMOUT in its ash shell) gets only the
# fixes whose files it reads the same way.
if [ "$OP" = "apply" ]; then
    [ -n "$OS_FAMILY" ] || { log_msg "Error: this OS (ID=$OS_ID) is not one nixguard-harden knows."; finish failure unsupported-os; }
    case "$FIX:$OS_FAMILY" in
        apport-off:debian) ;;
        apport-off:*|core-dumps:alpine|audit-rules:alpine|host-firewall:alpine|auto-updates:alpine|shell-timeout:alpine)
            log_msg "Error: $FIX does not apply to this OS (ID=$OS_ID)."; finish failure unsupported-os ;;
    esac
fi

[ -z "${MISSING_TOOL:-}" ] || finish failure not-installed
FN="fix_$(echo "$FIX" | tr '-' '_')"
MODULE_IN_USE=""; OTHER_FIREWALL=""
if [ "$OP" = "apply" ]; then
    # Already in place, and not by NixGuard: change nothing, so there is nothing to undo either.
    if ! applied "$FIX" && "$FN" check; then log_msg "$FIX is already in place; nothing was changed."; finish success already-compliant; fi
    log_msg "Applying $FIX."
    "$FN" apply; rc=$?
    case "$rc" in
        2) log_msg "Not applied: kernel module $MODULE_IN_USE is loaded, so something uses it."; finish failure module-in-use ;;
        3) log_msg "Not applied: the program this fix configures is not installed."; finish failure not-installed ;;
        4) log_msg "Not applied: the change did not validate and was taken back."; finish failure did-not-validate ;;
        5) log_msg "Not applied: audit rules are immutable until the next reboot."; finish failure audit-immutable ;;
        6) log_msg "Not applied: this OS's OpenSSH or OpenSSL has no post-quantum key exchange yet (needs OpenSSH 9.0+ or OpenSSL 3.5+)."; finish failure pq-unsupported ;;
        7) log_msg "Not applied: another firewall manager ($OTHER_FIREWALL) is in charge, so NixGuard does not turn on a second one."; finish failure other-firewall ;;
        8) log_msg "Not applied: the listening ports could not be read (ss), so turning the firewall on could cut a service off."; finish failure ports-unknown ;;
        9) log_msg "Not applied: another setting on this host keeps it off (a later apt.conf.d file, a masked unit, or a read-only TMOUT); change it there."; finish failure set-elsewhere ;;
        10) log_msg "Not applied: /etc/issue.net still shows OS details; apply login-banners first."; finish failure needs-login-banners ;;
        11) log_msg "Not applied: sshd reads only the OS's own configuration in /usr/etc/ssh and no drop-ins; NixGuard does not replace it with /etc/ssh/sshd_config."; finish failure sshd-config-layout ;;
        12) log_msg "Not applied: this OS's system-wide crypto policy sets the SSH and TLS algorithms; change it with update-crypto-policies instead."; finish failure crypto-policies ;;
        13) log_msg "Not applied: this OS's repositories publish no security advisories (CentOS), so security-only updates would install nothing."; finish failure no-security-errata ;;
        14) log_msg "Not applied: Amazon Linux 2023 is locked to one repository release, so automatic updates would install nothing; set releasever=latest first."; finish failure release-locked ;;
        15) log_msg "Not applied: no other way to run commands as root over SSH was found (a sudo user who can log in over SSH), so root login stays on."; finish failure no-other-admin ;;
    esac
    mark_applied "$FIX"
    [ -n "$ADMIN_USER" ] && log_msg "Root can still be reached over SSH through sudo by $ADMIN_USER."
    if "$FN" check; then log_msg "Applied $FIX and read it back."; finish success applied; fi
    log_msg "Applied $FIX, but the setting did not read back as expected."; finish failure not-in-effect
else
    if ! applied "$FIX" && [ ! -d "$STATE_DIR/$FIX" ]; then log_msg "Nothing to undo for $FIX."; finish success not-applied; fi
    log_msg "Undoing $FIX."
    "$FN" undo
    forget "$FIX"
    log_msg "Undid $FIX: what NixGuard changed is back as it was."; finish success restored
fi
