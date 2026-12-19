#!/bin/bash
# Checks for linux/active-response/nixguard-harden.sh. Every fix runs against a fake root (NIXGUARD_HARDEN_ROOT) with
# fake sysctl, sshd, systemctl, visudo, auditctl, augenrules, lsmod, ufw, ss, apt-config and unattended-upgrade, and logs
# to a temp file; nothing on this machine
# changes. Runs in a user namespace (unshare -r) so the script's chown to root works on the fake files.
# The main check: apply every fix, then undo every fix, and the fake root is byte for byte (and mode for mode) what it
# was before. Run: bash tests/linux-harden.test.sh   (needs bash, jq, unshare)
set -u
if [ "${NIXGUARD_TEST_IN_NS:-}" != "1" ]; then
    command -v unshare >/dev/null 2>&1 || { echo "missing unshare"; exit 2; }
    NIXGUARD_TEST_IN_NS=1 exec unshare -r bash "$0" "$@"
fi

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SCRIPT="$ROOT/linux/active-response/nixguard-harden.sh"
FAILS=0; PASSES=0
command -v jq >/dev/null 2>&1 || { echo "missing jq"; exit 2; }
bash -n "$SCRIPT" || { echo "FAIL: syntax"; exit 1; }

WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
FAKE_BIN="$WORK/bin"; mkdir -p "$FAKE_BIN"
export FAKE_STATE="$WORK/state"; mkdir -p "$FAKE_STATE"

# --- Fake commands -------------------------------------------------------------------------------------------------
cat > "$FAKE_BIN/sysctl" <<'EOF'
#!/bin/bash
# Runtime values in $FAKE_STATE/sysctl/<key>; defaults are the "insecure" ones a fresh host has.
d="$FAKE_STATE/sysctl"; mkdir -p "$d"
get() { [ -e "$d/$1" ] && cat "$d/$1" && return; case "$1" in *rp_filter) echo 2 ;; *log_martians|*suid_dumpable) echo 0 ;; *redirects|*accept_source_route|*accept_ra) echo 1 ;; *) echo 1 ;; esac; }
args=(); for a in "$@"; do case "$a" in -q) ;; *) args+=("$a") ;; esac; done
case "${args[0]}" in
  -n) get "${args[1]}" ;;
  -w) kv="${args[1]}"; echo "${kv#*=}" > "$d/${kv%%=*}" ;;
  *) echo "${args[0]} = $(get "${args[0]}")" ;;
esac
EOF
cat > "$FAKE_BIN/sshd" <<'EOF'
#!/bin/bash
# -t fails when SSHD_INVALID=1. -T prints stock values, overridden by what NixGuard's drop-ins set (lowercase keys).
case "$1" in
  -t) [ "${SSHD_INVALID:-0}" = "1" ] && exit 255; exit 0 ;;
  -T) d="$NIXGUARD_HARDEN_ROOT/etc/ssh/sshd_config.d"
      set_by() { cat "$d"/00-nixguard-*.conf 2>/dev/null | grep -v '^#' | awk -v k="$1" 'NF && tolower($1)==k {print $2; exit}'; }
      for kv in maxauthtries=6 logingracetime=120 maxstartups=10:30:100 clientaliveinterval=0 clientalivecountmax=3 banner=none \
                kexalgorithms=curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group16-sha512,diffie-hellman-group14-sha256,diffie-hellman-group14-sha1; do
          k="${kv%%=*}"; v=$(set_by "$k"); echo "$k ${v:-${kv#*=}}"
      done ;;
esac
EOF
cat > "$FAKE_BIN/ssh" <<'EOF'
#!/bin/bash
# -Q kex: with SSH_PQ=0 an OpenSSH older than 9.0 (no post-quantum key exchange).
[ "$1 $2" = "-Q kex" ] || exit 0
[ "${SSH_PQ:-1}" = "1" ] && printf 'mlkem768x25519-sha256\nsntrup761x25519-sha512\nsntrup761x25519-sha512@openssh.com\n'
printf 'curve25519-sha256\necdh-sha2-nistp256\ndiffie-hellman-group16-sha512\ndiffie-hellman-group14-sha256\ndiffie-hellman-group14-sha1\n'
EOF
cat > "$FAKE_BIN/openssl" <<'EOF'
#!/bin/bash
# OPENSSL_PQ=0: an OpenSSL older than 3.5 (no ML-KEM). s_client "negotiates" X25519MLKEM768 when the config in
# $OPENSSL_CONF pins no Groups list, or one that includes it.
case "$1" in
  list) [ "${OPENSSL_PQ:-1}" = "1" ] && echo "  ML-KEM-768 @ default"; echo "  RSA @ default" ;;
  req) shift; while [ $# -gt 0 ]; do case "$1" in -keyout|-out) : > "$2"; shift ;; esac; shift; done ;;
  s_server) exit 0 ;;
  s_client)
      if [ "${OPENSSL_PQ:-1}" = "1" ] && { ! grep -qiE '^[[:space:]]*(Groups|Curves)[[:space:]]*=' "$OPENSSL_CONF" 2>/dev/null \
            || grep -iE '^[[:space:]]*(Groups|Curves)[[:space:]]*=' "$OPENSSL_CONF" | grep -q X25519MLKEM768; }; then
          echo "Negotiated TLS1.3 group: X25519MLKEM768"
      else echo "handshake failure"; exit 1; fi ;;
esac
EOF
cat > "$FAKE_BIN/systemctl" <<'EOF'
#!/bin/bash
# Unit states in $FAKE_STATE/unit.<name> (the is-enabled word). Defaults: apport and apt-daily.timer enabled, ufw and
# apt-daily-upgrade.timer disabled. OTHER_FW names a firewall service that is active.
echo "systemctl $*" >> "$FAKE_STATE/calls"
args=(); for a in "$@"; do case "$a" in --now|-q) ;; *) args+=("$a") ;; esac; done
unit="${args[1]:-}"; f="$FAKE_STATE/unit.${unit%.service}"
if [ ! -e "$f" ]; then case "${unit%.service}" in apport|apt-daily.timer) echo enabled ;; *) echo disabled ;; esac > "$f"; fi
case "${args[0]}" in
  is-enabled) cat "$f"; grep -qx enabled "$f"; exit ;;
  enable) grep -qx masked "$f" && exit 1; echo enabled > "$f" ;;
  disable) grep -qx masked "$f" || echo disabled > "$f" ;;
  is-active) case "${unit%.service}" in
      rsyslog) exit 0 ;;
      ufw) grep -qx 'ENABLED=yes' "$NIXGUARD_HARDEN_ROOT/etc/ufw/ufw.conf" && echo active ;;
      *) [ "$unit" = "${OTHER_FW:-}" ] && { echo active; exit 0; }; echo inactive; exit 3 ;;
    esac ;;
esac
exit 0
EOF
mkdir -p "$FAKE_BIN/ufw.d" "$FAKE_BIN/uu.d"
cat > "$FAKE_BIN/ufw.d/ufw" <<'EOF'
#!/bin/bash
# Rules as their command words in /etc/ufw/user.rules; ENABLED in /etc/ufw/ufw.conf. UFW_ENABLE_FAIL=1: enable fails.
r="$NIXGUARD_HARDEN_ROOT/etc/ufw"; [ "$1" = "--force" ] && shift
case "$1" in
  enable) [ "${UFW_ENABLE_FAIL:-0}" = "1" ] && exit 1; sed -i 's/^ENABLED=.*/ENABLED=yes/' "$r/ufw.conf" ;;
  disable) sed -i 's/^ENABLED=.*/ENABLED=no/' "$r/ufw.conf" ;;
  reload) exit 0 ;;
  allow|deny) grep -qxF "$*" "$r/user.rules" || echo "$*" >> "$r/user.rules" ;;
  status)
    grep -qx 'ENABLED=yes' "$r/ufw.conf" && echo "Status: active" || { echo "Status: inactive"; exit 0; }
    [ "${2:-}" = "verbose" ] || exit 0
    printf 'Default: deny (incoming), allow (outgoing), disabled (routed)\n\nTo                         Action      From\n--                         ------      ----\n'
    while read -r line; do
      set -- $line
      case "$line" in
        "allow in on lo") printf 'Anywhere on lo             ALLOW IN    Anywhere\nAnywhere (v6) on lo        ALLOW IN    Anywhere (v6)\n' ;;
        "allow out on lo") printf 'Anywhere                   ALLOW OUT   Anywhere on lo\nAnywhere (v6)              ALLOW OUT   Anywhere (v6) on lo\n' ;;
        "deny in from 127.0.0.0/8") echo 'Anywhere                   DENY IN     127.0.0.0/8' ;;
        "deny in from ::1") echo 'Anywhere (v6)              DENY IN     ::1' ;;
        "allow "*) printf '%-26s ALLOW IN    Anywhere                   # nixguard\n' "$2" ;;
      esac
    done < "$r/user.rules" ;;
esac
EOF
cat > "$FAKE_BIN/ss" <<'EOF'
#!/bin/bash
# SSH and a web app on every address, a DHCP client on eth0, loopback-only DNS and printing. SS_FAIL=1: fails.
[ "${SS_FAIL:-0}" = "1" ] && exit 1
cat <<'OUT'
udp   UNCONN 0      0         127.0.0.53%lo:53        0.0.0.0:*
udp   UNCONN 0      0       10.0.0.5%eth0:68        0.0.0.0:*
tcp   LISTEN 0      4096          0.0.0.0:22        0.0.0.0:*
tcp   LISTEN 0      4096             [::]:22           [::]:*
tcp   LISTEN 0      511                 *:8080              *:*
tcp   LISTEN 0      4096        127.0.0.1:631       0.0.0.0:*
tcp   LISTEN 0      4096            [::1]:631          [::]:*
OUT
EOF
cat > "$FAKE_BIN/apt-config" <<'EOF'
#!/bin/bash
# "shell V <key>": the last value an /etc/apt/apt.conf.d file sets for the key, files in name order.
[ "$1" = "shell" ] || exit 0
v=$(cat "$NIXGUARD_HARDEN_ROOT"/etc/apt/apt.conf.d/* 2>/dev/null | grep -F "$3 " | tail -1 | sed -E 's/.*"(.*)";.*/\1/')
[ -n "$v" ] && echo "$2='$v'"; exit 0
EOF
printf '#!/bin/bash\nexit 0\n' > "$FAKE_BIN/uu.d/unattended-upgrade"
chmod +x "$FAKE_BIN"/ufw.d/* "$FAKE_BIN"/uu.d/*
cat > "$FAKE_BIN/visudo" <<'EOF'
#!/bin/bash
[ "${VISUDO_INVALID:-0}" = "1" ] && exit 1; exit 0
EOF
cat > "$FAKE_BIN/augenrules" <<'EOF'
#!/bin/bash
# Loads every rules.d file into the "kernel" list.
cat "$NIXGUARD_HARDEN_ROOT"/etc/audit/rules.d/*.rules 2>/dev/null | grep -v '^#' > "$FAKE_STATE/audit.loaded"; exit 0
EOF
cat > "$FAKE_BIN/auditctl" <<'EOF'
#!/bin/bash
case "$1" in
  -s) echo "enabled ${AUDIT_ENABLED:-1}" ;;
  -l) cat "$FAKE_STATE/audit.loaded" 2>/dev/null ;;
esac
EOF
cat > "$FAKE_BIN/lsmod" <<'EOF'
#!/bin/bash
echo "Module Size Used"; [ -n "${LOADED_MODULE:-}" ] && echo "$LOADED_MODULE 16384 0"; exit 0
EOF
chmod +x "$FAKE_BIN"/*
for tool in bash jq date stat sed grep awk cp rm mkdir chmod chown cat tr basename dirname printf sort diff find xargs wc tail head ls mv touch id env mktemp sleep timeout; do
    ln -sf "$(PATH=/usr/bin:/bin command -v "$tool")" "$FAKE_BIN/$tool" 2>/dev/null
done

# --- A fake Ubuntu root ----------------------------------------------------------------------------------------------
make_root() { # <dir>
    local r="$1"
    mkdir -p "$r"/etc/{ssl,sysctl.d,security/limits.d,modprobe.d,ssh/sshd_config.d,default,rsyslog.d,sudoers.d,audit/rules.d,cron.hourly,cron.daily,cron.weekly,cron.monthly,cron.d,pam.d,apparmor,apparmor.d,netplan,network}
    mkdir -p "$r"/var/log "$r"/var/run "$r"/usr/bin "$r"/usr/sbin "$r"/var/ossec/logs "$r"/etc/ufw "$r"/etc/apt/apt.conf.d "$r"/etc/profile.d
    printf 'ENABLED=no\nLOGLEVEL=low\n' > "$r/etc/ufw/ufw.conf"; : > "$r/etc/ufw/user.rules"; : > "$r/etc/ufw/user6.rules"
    printf 'IPV6=yes\nDEFAULT_INPUT_POLICY="DROP"\n' > "$r/etc/default/ufw"; mkdir -p "$r/proc/net"; : > "$r/proc/net/if_inet6"
    printf 'APT::Periodic::Update-Package-Lists "1";\n' > "$r/etc/apt/apt.conf.d/10periodic"
    printf 'if [ -d /etc/profile.d ]; then for i in /etc/profile.d/*.sh; do . "$i"; done; fi\n' > "$r/etc/profile"
    printf 'export EDITOR=vi\n' > "$r/etc/profile.d/editor.sh"
    printf 'ID=ubuntu\nID_LIKE=debian\n' > "$r/etc/os-release"
    printf 'SHELL=/bin/sh\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n' > "$r/etc/crontab"; chmod 644 "$r/etc/crontab"
    chmod 755 "$r"/etc/cron.{hourly,daily,weekly,monthly,d}
    printf 'Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n' > "$r/etc/ssh/sshd_config"; chmod 644 "$r/etc/ssh/sshd_config"
    printf 'Ubuntu 24.04.4 LTS \\n \\l\n' > "$r/etc/issue"; printf 'Ubuntu 24.04.4 LTS\n' > "$r/etc/issue.net"
    printf '# set this to 0 to disable apport\nenabled=1\n' > "$r/etc/default/apport"
    printf 'UID_MIN\t\t\t 1000\n' > "$r/etc/login.defs"
    printf 'openssl_conf = openssl_init\n[system_default_sect]\nMinProtocol = TLSv1.2\nGroups = X25519:P-256\n' > "$r/etc/ssl/openssl.cnf"
    printf 'root ALL=(ALL:ALL) ALL\n' > "$r/etc/sudoers"; chmod 440 "$r/etc/sudoers"
    printf -- '-w /etc/existing -p wa -k existing\n' > "$r/etc/audit/rules.d/audit.rules"
    for f in etc/group etc/passwd etc/gshadow etc/shadow etc/nsswitch.conf etc/hosts etc/networks etc/localtime var/log/wtmp var/log/btmp var/run/utmp var/log/lastlog usr/bin/chcon usr/bin/setfacl usr/bin/chacl usr/sbin/usermod usr/bin/kmod; do
        : > "$r/$f"
    done
}
FIXES="net-redirects net-rp-filter core-dumps kernel-modules cron-permissions sshd-config-permissions sshd-limits login-banners apport-off rsyslog-file-mode sudo-logfile audit-rules ssh-pq-kex tls-pq-groups host-firewall auto-updates shell-timeout sshd-banner"

FAKE_ROOT="$WORK/root"
reset_root() { rm -rf "$FAKE_ROOT" "$FAKE_STATE"; mkdir -p "$FAKE_STATE"; make_root "$FAKE_ROOT"; augenrules_init; }
augenrules_init() { NIXGUARD_HARDEN_ROOT="$FAKE_ROOT" PATH="$FAKE_BIN" "$FAKE_BIN/augenrules"; }
LOG="$WORK/ar.log"
run() { # <op> <fix> [run id]  -> the reason word of the result line. NO_UFW / NO_UU: ufw / unattended-upgrade missing.
    : > "$LOG"
    local path="$FAKE_BIN"
    [ -z "${NO_UFW:-}" ] && path="$path:$FAKE_BIN/ufw.d"
    [ -z "${NO_UU:-}" ] && path="$path:$FAKE_BIN/uu.d"
    printf '{"version":1,"command":"add","parameters":{"extra_args":["%s","%s","%s"],"program":"nixguard-harden"}}\n' "$1" "$2" "${3:-ngr-0123456789abcdef}" \
        | env -i PATH="$path" HOME="$WORK" FAKE_STATE="$FAKE_STATE" NIXGUARD_HARDEN_ROOT="$FAKE_ROOT" NIXGUARD_AR_LOG="$LOG" \
              SSHD_INVALID="${SSHD_INVALID:-0}" VISUDO_INVALID="${VISUDO_INVALID:-0}" AUDIT_ENABLED="${AUDIT_ENABLED:-1}" LOADED_MODULE="${LOADED_MODULE:-}" SSH_PQ="${SSH_PQ:-1}" OPENSSL_PQ="${OPENSSL_PQ:-1}" \
              OTHER_FW="${OTHER_FW:-}" SS_FAIL="${SS_FAIL:-0}" UFW_ENABLE_FAIL="${UFW_ENABLE_FAIL:-0}" \
              bash "$SCRIPT" >/dev/null 2>&1
    result_line | jq -r '.nixguard.result + " " + .nixguard.reason'
}
result_line() { grep 'active-response/bin/nixguard-harden: ' "$LOG" | tail -1 | sed 's/^.*nixguard-harden: //'; }
expect() { # <name> <expected> <actual>
    if [ "$2" = "$3" ]; then PASSES=$((PASSES + 1)); else FAILS=$((FAILS + 1)); echo "FAIL: $1: expected [$2], got [$3]"; fi
}
tree_of() { (cd "$1" && find . -path ./var/ossec -prune -o -print0 | sort -z | xargs -0 stat -c '%n %a %s' && find . -path ./var/ossec -prune -o -type f -print0 | sort -z | xargs -0 cat); }

# 1. Every fix applies, reads back, and its result line names the fix, the run and the action.
reset_root
for fix in $FIXES; do expect "apply $fix" "success applied" "$(run apply "$fix")"; done
expect "result line shape" "harden net-redirects ngr-0123456789abcdef add nixguard-harden" \
    "$(run apply net-redirects | true; result_line | jq -r '[.nixguard.action, .nixguard.target, .nixguard.run, .command, .parameters.program] | join(" ")')"
expect "sysctl applied" "0" "$(cat "$FAKE_STATE/sysctl/net.ipv4.conf.all.accept_redirects")"
expect "crontab mode" "600" "$(stat -c %a "$FAKE_ROOT/etc/crontab")"
expect "cron.d mode" "700" "$(stat -c %a "$FAKE_ROOT/etc/cron.d")"
expect "sshd_config mode" "600" "$(stat -c %a "$FAKE_ROOT/etc/ssh/sshd_config")"
expect "sshd_config untouched" "PermitRootLogin yes" "$(tail -1 "$FAKE_ROOT/etc/ssh/sshd_config")"
expect "banner" "Authorized users only. All activity may be monitored and reported." "$(cat "$FAKE_ROOT/etc/issue")"
expect "apport file" "enabled=0" "$(grep '^enabled' "$FAKE_ROOT/etc/default/apport")"
expect "apport service" "disabled" "$(cat "$FAKE_STATE/unit.apport")"
expect "sudoers mode kept" "440" "$(stat -c %a "$FAKE_ROOT/etc/sudoers")"
expect "sudo log line in /etc/sudoers" "1" "$(grep -cx "Defaults logfile=/var/log/sudo.log" "$FAKE_ROOT/etc/sudoers")"
expect "faillock watched even before it exists" "1" "$(grep -c -- "-w /var/run/faillock -p wa -k logins" "$FAKE_ROOT/etc/audit/rules.d/60-nixguard.rules")"
expect "audit keys loaded" "12" "$(grep -oE -- '-k [A-Za-z_-]+' "$FAKE_STATE/audit.loaded" | sort -u | grep -vc existing)"
expect "audit never immutable" "0" "$(grep -c -- '^-e' "$FAKE_STATE/audit.loaded")"
expect "existing audit rules kept" "1" "$(grep -c -- '-k existing' "$FAKE_STATE/audit.loaded")"
expect "uid_min from login.defs" "1" "$(grep -c -- '-F auid>=1000' "$FAKE_ROOT/etc/audit/rules.d/60-nixguard.rules" | awk '{print ($1>0)}')"

expect "pq kex first, others kept, no sha1" "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group16-sha512,diffie-hellman-group14-sha256" \
    "$(grep '^KexAlgorithms' "$FAKE_ROOT/etc/ssh/sshd_config.d/00-nixguard-pq-kex.conf")"
expect "pq kex drop-in mode" "600" "$(stat -c %a "$FAKE_ROOT/etc/ssh/sshd_config.d/00-nixguard-pq-kex.conf")"
expect "hybrid group first in the pinned list" "Groups = X25519MLKEM768:X25519:P-256" "$(grep '^Groups' "$FAKE_ROOT/etc/ssl/openssl.cnf")"
expect "rest of openssl.cnf untouched" "MinProtocol = TLSv1.2" "$(grep '^MinProtocol' "$FAKE_ROOT/etc/ssl/openssl.cnf")"
expect "re-apply tls keeps one hybrid group" "1" "$(run apply tls-pq-groups >/dev/null; grep -o X25519MLKEM768 "$FAKE_ROOT/etc/ssl/openssl.cnf" | wc -l)"

# 2. Applying twice keeps the original saved, so undo still restores the state before the first apply.
expect "re-apply" "success applied" "$(run apply login-banners)"

# 3. Undo every fix: the fake root is back to exactly what it was.
reset_root
before=$(tree_of "$FAKE_ROOT"); sysctl_before=$(ls "$FAKE_STATE/sysctl" 2>/dev/null | wc -l)
for fix in $FIXES; do run apply "$fix" >/dev/null; done
run apply login-banners >/dev/null
for fix in $FIXES; do expect "undo $fix" "success restored" "$(run undo "$fix")"; done
expect "tree restored" "same" "$([ "$(tree_of "$FAKE_ROOT")" = "$before" ] && echo same || echo different)"
expect "sysctl restored" "1" "$(cat "$FAKE_STATE/sysctl/net.ipv4.conf.all.accept_redirects")"
expect "rp_filter restored" "2" "$(cat "$FAKE_STATE/sysctl/net.ipv4.conf.all.rp_filter")"
expect "apport service restored" "enabled" "$(cat "$FAKE_STATE/unit.apport")"
expect "audit rules unloaded" "0" "$(grep -vc -- '-k existing' "$FAKE_STATE/audit.loaded")"
expect "undo result line" "unharden delete" "$(result_line | jq -r '.nixguard.action + " " + .command')"
expect "state forgotten" "0" "$(ls "$FAKE_ROOT/var/ossec/nixguard-harden" 2>/dev/null | wc -l)"
expect "undo when nothing applied" "success not-applied" "$(run undo core-dumps)"

# 4. Refusals: nothing is changed.
reset_root; before=$(tree_of "$FAKE_ROOT")
expect "unknown fix" "failure unknown-fix" "$(run apply 'rm -rf /')"
expect "unknown op" "failure invalid-operation" "$(run delete core-dumps)"
expect "bad run id dropped" "" "$(run apply 'x;id' 'ngr-zz' >/dev/null; result_line | jq -r .nixguard.run)"
printf 'ID=fedora\nID_LIKE="rhel centos"\n' > "$FAKE_ROOT/etc/os-release"
expect "not Debian or Ubuntu" "failure unsupported-os" "$(run apply core-dumps)"
printf 'ID=debian\n' > "$FAKE_ROOT/etc/os-release"
LOADED_MODULE=sctp; expect "module in use" "failure module-in-use" "$(run apply kernel-modules)"; LOADED_MODULE=""
SSHD_INVALID=1; expect "sshd -t fails" "failure did-not-validate" "$(run apply sshd-limits)"; SSHD_INVALID=0
expect "sshd drop-in removed" "absent" "$([ -e "$FAKE_ROOT/etc/ssh/sshd_config.d/00-nixguard-hardening.conf" ] && echo present || echo absent)"
VISUDO_INVALID=1; expect "visudo fails" "failure did-not-validate" "$(run apply sudo-logfile)"; VISUDO_INVALID=0
expect "sudoers unchanged after visudo fails" "root ALL=(ALL:ALL) ALL" "$(cat "$FAKE_ROOT/etc/sudoers")"
AUDIT_ENABLED=2; expect "audit immutable" "failure audit-immutable" "$(run apply audit-rules)"; AUDIT_ENABLED=1
SSH_PQ=0; expect "openssh without pq kex" "failure pq-unsupported" "$(run apply ssh-pq-kex)"; SSH_PQ=1
OPENSSL_PQ=0; expect "openssl without ml-kem" "failure pq-unsupported" "$(run apply tls-pq-groups)"; OPENSSL_PQ=1
SSHD_INVALID=1; expect "pq kex rejected by sshd -t" "failure did-not-validate" "$(run apply ssh-pq-kex)"; SSHD_INVALID=0
printf 'ID=ubuntu\nID_LIKE=debian\n' > "$FAKE_ROOT/etc/os-release"
expect "refusals changed nothing" "same" "$([ "$(tree_of "$FAKE_ROOT")" = "$before" ] && echo same || echo different)"

# 5. A host whose OpenSSL already offers the hybrid group (no Groups pin): nothing to change, and it reads back.
reset_root; printf '[system_default_sect]\nMinProtocol = TLSv1.2\n' > "$FAKE_ROOT/etc/ssl/openssl.cnf"; before=$(tree_of "$FAKE_ROOT")
expect "tls default already hybrid" "success already-compliant" "$(run apply tls-pq-groups)"
expect "tls default: file unchanged" "same" "$([ "$(tree_of "$FAKE_ROOT")" = "$before" ] && echo same || echo different)"

# 6. Host firewall: every listening non-loopback port is allowed before ufw goes on; loopback rules as CIS asks.
reset_root
expect "firewall apply" "success applied" "$(run apply host-firewall)"
expect "ufw on" "ENABLED=yes" "$(grep ENABLED "$FAKE_ROOT/etc/ufw/ufw.conf")"
expect "ufw service enabled" "enabled" "$(cat "$FAKE_STATE/unit.ufw")"
expect "listening ports allowed, loopback ones not" "allow 22/tcp comment nixguard|allow 68/udp comment nixguard|allow 8080/tcp comment nixguard" \
    "$(grep '^allow [0-9]' "$FAKE_ROOT/etc/ufw/user.rules" | sort | paste -sd'|')"
expect "loopback rules" "4" "$(grep -cE '^(allow in on lo|allow out on lo|deny in from 127.0.0.0/8|deny in from ::1)$' "$FAKE_ROOT/etc/ufw/user.rules")"
expect "default policies untouched" 'DEFAULT_INPUT_POLICY="DROP"' "$(grep POLICY "$FAKE_ROOT/etc/default/ufw")"
expect "firewall re-apply" "success applied" "$(run apply host-firewall)"
expect "firewall result names the fix" "harden host-firewall" "$(result_line | jq -r '.nixguard.action + " " + .nixguard.target')"
expect "firewall undo" "success restored" "$(run undo host-firewall)"
expect "ufw off again" "ENABLED=no" "$(grep ENABLED "$FAKE_ROOT/etc/ufw/ufw.conf")"
expect "ufw rules back" "0" "$(wc -c < "$FAKE_ROOT/etc/ufw/user.rules")"
expect "ufw service back" "disabled" "$(cat "$FAKE_STATE/unit.ufw")"

# ufw already on but without the loopback rules: only those are added; no port is opened that the owner's rules block.
reset_root; sed -i 's/ENABLED=no/ENABLED=yes/' "$FAKE_ROOT/etc/ufw/ufw.conf"; echo 'allow 22/tcp' > "$FAKE_ROOT/etc/ufw/user.rules"
expect "ufw already on: apply" "success applied" "$(run apply host-firewall)"
expect "ufw already on: no port opened" "allow 22/tcp" "$(grep '^allow [0-9]' "$FAKE_ROOT/etc/ufw/user.rules")"
expect "ufw already on: loopback rules added" "4" "$(grep -cE '^(allow in on lo|allow out on lo|deny in from 127.0.0.0/8|deny in from ::1)$' "$FAKE_ROOT/etc/ufw/user.rules")"
expect "ufw already on: undo keeps it on" "success restored|ENABLED=yes|allow 22/tcp" "$(run undo host-firewall)|$(grep ENABLED "$FAKE_ROOT/etc/ufw/ufw.conf")|$(cat "$FAKE_ROOT/etc/ufw/user.rules")"

# A host without IPv6: no IPv6 rule is tried (ufw would refuse it), the IPv4 firewall still goes on.
reset_root; rm "$FAKE_ROOT/proc/net/if_inet6"
expect "no ipv6: firewall apply" "success applied" "$(run apply host-firewall)"
expect "no ipv6: no ::1 rule" "0" "$(grep -c '::1' "$FAKE_ROOT/etc/ufw/user.rules")"

# 7. Already compliant: nothing is changed, and there is nothing to undo.
reset_root
printf 'allow in on lo\nallow out on lo\ndeny in from 127.0.0.0/8\ndeny in from ::1\n' > "$FAKE_ROOT/etc/ufw/user.rules"
sed -i 's/ENABLED=no/ENABLED=yes/' "$FAKE_ROOT/etc/ufw/ufw.conf"; echo enabled > "$FAKE_STATE/unit.ufw"
printf 'APT::Periodic::Unattended-Upgrade "1";\n' > "$FAKE_ROOT/etc/apt/apt.conf.d/20auto-upgrades"; echo enabled > "$FAKE_STATE/unit.apt-daily-upgrade.timer"
printf 'TMOUT=600\nreadonly TMOUT\nexport TMOUT\n' > "$FAKE_ROOT/etc/profile.d/site-tmout.sh"
before=$(tree_of "$FAKE_ROOT")
for fix in host-firewall auto-updates shell-timeout; do expect "already compliant: $fix" "success already-compliant" "$(run apply "$fix")"; done
expect "already compliant: nothing changed" "same" "$([ "$(tree_of "$FAKE_ROOT")" = "$before" ] && echo same || echo different)"
expect "already compliant: no ufw call that changes state" "0" "$(grep -c 'systemctl enable' "$FAKE_STATE/calls")"
expect "already compliant: nothing to undo" "success not-applied" "$(run undo host-firewall)"

# 8. Automatic updates, shell timeout and the SSH banner.
reset_root
expect "auto-updates apply" "success applied" "$(run apply auto-updates)"
expect "auto-updates file" 'APT::Periodic::Unattended-Upgrade "1";' "$(grep Unattended "$FAKE_ROOT/etc/apt/apt.conf.d/60-nixguard-auto-upgrades")"
expect "disabled apt timer enabled" "enabled" "$(cat "$FAKE_STATE/unit.apt-daily-upgrade.timer")"
expect "auto-updates undo" "success restored" "$(run undo auto-updates)"
expect "apt timer back" "disabled" "$(cat "$FAKE_STATE/unit.apt-daily-upgrade.timer")"
expect "tmout file" "TMOUT=900|readonly TMOUT|export TMOUT" "$(run apply shell-timeout >/dev/null; grep -v '^#' "$FAKE_ROOT/etc/profile.d/60-nixguard-tmout.sh" | paste -sd'|')"
expect "sshd banner needs login banners first" "failure needs-login-banners" "$(run apply sshd-banner)"
run apply login-banners >/dev/null
expect "sshd banner" "success applied" "$(run apply sshd-banner)"
expect "sshd banner drop-in" "Banner /etc/issue.net" "$(grep '^Banner' "$FAKE_ROOT/etc/ssh/sshd_config.d/00-nixguard-banner.conf")"

# 9. Refusals of the new fixes: each leaves the host as it was.
reset_root; before=$(tree_of "$FAKE_ROOT")
OTHER_FW=firewalld; expect "firewalld in charge" "failure other-firewall" "$(run apply host-firewall)"; OTHER_FW=""
OTHER_FW=nftables; expect "nftables in charge" "failure other-firewall" "$(run apply host-firewall)"; OTHER_FW=""
SS_FAIL=1; expect "ports unknown" "failure ports-unknown" "$(run apply host-firewall)"; SS_FAIL=0
NO_UFW=1; expect "no ufw" "failure not-installed" "$(run apply host-firewall)"; NO_UFW=""
UFW_ENABLE_FAIL=1; expect "ufw enable fails" "failure did-not-validate" "$(run apply host-firewall)"; UFW_ENABLE_FAIL=0
NO_UU=1; expect "no unattended-upgrades" "failure not-installed" "$(run apply auto-updates)"; NO_UU=""
echo masked > "$FAKE_STATE/unit.apt-daily-upgrade.timer"
expect "apt timer masked" "failure set-elsewhere" "$(run apply auto-updates)"; rm -f "$FAKE_STATE/unit.apt-daily-upgrade.timer"
expect "refusals of new fixes changed nothing" "same" "$([ "$(tree_of "$FAKE_ROOT")" = "$before" ] && echo same || echo different)"
expect "firewall state forgotten after a refusal" "absent" "$([ -e "$FAKE_ROOT/var/ossec/nixguard-harden/host-firewall" ] && echo present || echo absent)"
printf 'APT::Periodic::Unattended-Upgrade "0";\n' > "$FAKE_ROOT/etc/apt/apt.conf.d/99local"
expect "later apt file keeps it off" "failure set-elsewhere" "$(run apply auto-updates)"
printf 'APT::Periodic::Enable "0";\n' > "$FAKE_ROOT/etc/apt/apt.conf.d/99local"
expect "periodic apt jobs turned off" "failure set-elsewhere" "$(run apply auto-updates)"
expect "our apt file taken back" "absent" "$([ -e "$FAKE_ROOT/etc/apt/apt.conf.d/60-nixguard-auto-upgrades" ] && echo present || echo absent)"
printf 'TMOUT=3600\nreadonly TMOUT\nexport TMOUT\n' > "$FAKE_ROOT/etc/profile.d/site-tmout.sh"
expect "read-only TMOUT elsewhere" "failure set-elsewhere" "$(run apply shell-timeout)"
expect "no tmout file written" "absent" "$([ -e "$FAKE_ROOT/etc/profile.d/60-nixguard-tmout.sh" ] && echo present || echo absent)"

echo "linux-harden: $PASSES passed, $FAILS failed"
[ "$FAILS" = "0" ]
