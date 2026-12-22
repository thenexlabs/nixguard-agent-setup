#!/bin/bash
# Wazuh Active Response script: cuts this Linux host off the network except for its own Wazuh manager.
# NixGuard runs it as "!nixguard-isolate-host.sh" with extra_args [<allow>, <run id>, <minutes>]:
#   allow    the manager's addresses: 1 to 8 IPv4 or IPv6 literals separated by commas
#   run id   ngr-<20 hex>, echoed in the result line
#   minutes  60 to 10080: when this host releases itself. Left out: 1440 (24 hours). There is no isolation without an
#            end, because a host that lost its manager could never be told to release.
# nixguard-release-host.sh ends it, and has the timer, the clean-up and the reboot handling. Both are described in
# README.md, "Isolate a host".
#
# What passes while isolated: loopback; TCP to the manager's ports 1514 and 1515 and the replies (never a new
# connection from the manager); DHCP; IPv6 neighbour discovery; "packet too big" errors. Everything else is dropped in,
# out and forwarded (containers), for connections that were already open too: the rules look at addresses, not at
# connection state, so there is no "established" exception for an attacker's session to use.
# DNS does not pass, because it is an easy way to carry data out. An agent configured with a manager name keeps working
# because the name is pinned in /etc/hosts for the time of the isolation.
#
# Order, so that no crash or mistake can strand the host: check everything and refuse (nothing changed) - save the
# state - start the timer that releases - pin the name - load all rules in one commit - connect to the manager - and if
# that fails, take it all back at once.
set -u

R="${NIXGUARD_ISOLATE_ROOT:-}" # tests only
[ -n "$R" ] || PATH="/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"
umask 077
OSSEC="$R/var/ossec"
LOG_FILE="${NIXGUARD_AR_LOG:-$OSSEC/logs/active-responses.log}"
STATE="$R/var/lib/nixguard-isolate"
WORK="$R/run/nixguard-isolate.work" # /run belongs to root
HOSTS="$R/etc/hosts"
UNITS="$R/etc/systemd/system"
PROC="$R/proc"
MARK="# nixguard-isolate"
TABLE="nixguard_isolate"
RELEASE="$(cd "$(dirname "$0")" && pwd)/nixguard-release-host.sh"

RUN_ID=""; TARGET=""; EMITTED=0; APPLYING=0; LOCKED=0

log_msg() { echo "$(date '+%Y/%m/%d %H:%M:%S') nixguard-isolate-host: $1" >> "$LOG_FILE"; } 2>/dev/null

# Same line shape as nixguard-remediate.sh (Wazuh's ar_log_json decoder, stock rule 657). TARGET is the agent id
# (digits), RUN_ID matches ^ngr-[a-f0-9]{20}$ or is empty, the reason is a fixed word from this file.
emit_result() { # <success|failure> <reason>
    EMITTED=1
    echo "$(date '+%Y/%m/%d %H:%M:%S') active-response/bin/nixguard-isolate-host: {\"version\":1,\"command\":\"add\",\"parameters\":{\"program\":\"nixguard-isolate-host\"},\"nixguard\":{\"action\":\"isolate-host\",\"target\":\"$TARGET\",\"run\":\"$RUN_ID\",\"result\":\"$1\",\"reason\":\"$2\"}}" >> "$LOG_FILE"
} 2>/dev/null
refuse() { # <reason> <log text>: nothing was changed
    log_msg "Refused: $2"; emit_result failure "$1"; exit 1
}
roll_back() { # <reason> <log text>
    log_msg "Error: $2 Rolling back." # APPLYING stays 1: stopped in here, on_exit rolls back again and says how that went
    if bash "$RELEASE" --rollback; then emit_result failure "$1"
    else log_msg "Error: the roll back failed; the timer keeps trying."; emit_result failure rollback_failed; fi
    exit 1
}
# shellcheck disable=SC2329 # called by the trap
on_exit() {
    [ "$LOCKED" = 1 ] && rm -rf "$R/run/nixguard-isolate.work"
    [ "$EMITTED" = 1 ] && return
    if [ "$APPLYING" = 1 ] && ! bash "$RELEASE" --rollback; then
        log_msg "Error: stopped half way, and the roll back failed; the timer keeps trying."
        emit_result failure rollback_failed
        return
    fi
    emit_result failure error
}
trap on_exit EXIT
trap 'exit 1' HUP INT TERM

put() { printf '%s\n' "$2" > "$STATE/$1.tmp" && mv -f "$STATE/$1.tmp" "$STATE/$1"; }

# --- Addresses -----------------------------------------------------------------------------------------------------
V4_RE='^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$'
norm_ip() { # prints one spelling per address (IPv6: eight groups, lower case, no leading zeros); 1 if it is not one
    local a="$1" left right="" out="" g groups=() tail=() n
    [[ "$a" =~ ^::[fF]{4}:[0-9.]+$ ]] && a="${a##*:}" # an IPv4 peer of a dual-stack socket
    if [[ "$a" =~ $V4_RE ]]; then echo "$a"; return 0; fi
    [[ "$a" =~ ^[0-9A-Fa-f:]+$ && "$a" == *:* && "$a" != *:::* && "$a" != *::*::* ]] || return 1
    left="$a"
    if [[ "$a" == *::* ]]; then left="${a%%::*}"; right="${a#*::}"; fi
    [[ "$left" != :* && "$left" != *: && "$right" != :* && "$right" != *: ]] || return 1
    [ -n "$left" ] && IFS=: read -r -a groups <<< "$left"
    [ -n "$right" ] && IFS=: read -r -a tail <<< "$right"
    n=$((${#groups[@]} + ${#tail[@]}))
    if [[ "$a" == *::* ]]; then
        [ "$n" -le 7 ] || return 1
        while [ "$n" -lt 8 ]; do groups+=(0); n=$((n + 1)); done
    fi
    [ "$n" = 8 ] || return 1
    for g in "${groups[@]}" ${tail[@]+"${tail[@]}"}; do
        [[ "$g" =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1
        out="$out:$(printf '%x' "$((16#$g))")"
    done
    echo "${out#:}"
}
usable_manager() { # not loopback, "any", multicast, link-local (needs an interface) or an old IPv4-in-IPv6 form
    case "$1" in
        0.*|127.*|22[4-9].*|23[0-9].*|24[0-9].*|25[0-5].*) return 1 ;;
        0:0:0:0:0:*|ff??:*|fe[89ab]?:*) return 1 ;;
    esac
    return 0
}
allowed() { case " $ALLOW " in *" $1 "*) return 0 ;; esac; return 1; }

# --- Input ---------------------------------------------------------------------------------------------------------
KEY_ID=""
if [ -r "$OSSEC/etc/client.keys" ]; then read -r KEY_ID _ < "$OSSEC/etc/client.keys"; fi
if [[ "$KEY_ID" =~ ^[0-9]{3,10}$ ]]; then TARGET="$KEY_ID"; fi

INPUT_JSON=""
read -r -t 30 INPUT_JSON
[ -n "$INPUT_JSON" ] || refuse no_input "no input received from stdin."
for tool in jq ip ss flock timeout getent awk sed grep cmp; do
    command -v "$tool" >/dev/null 2>&1 || refuse not_installed "this script needs $tool."
done
arg() { jq -r --argjson i "$1" '.parameters.extra_args[$i] // empty | if type == "string" or type == "number" then tostring else "?" end' <<< "$INPUT_JSON" 2>/dev/null; }
RAW_ALLOW=$(arg 0); RAW_RUN=$(arg 1); RAW_EXPIRES=$(arg 2)
[[ "$RAW_RUN" =~ ^ngr-[a-f0-9]{20}$ ]] || refuse invalid_run "the run id is not ngr-<20 hex>."
RUN_ID="$RAW_RUN"
[[ "$(jq -r '.parameters.extra_args | length' <<< "$INPUT_JSON" 2>/dev/null)" =~ ^[23]$ ]] || refuse invalid_args "more arguments than this script knows."
MINUTES="${RAW_EXPIRES:-1440}"
[[ "$MINUTES" =~ ^[1-9][0-9]{1,4}$ ]] && [ "$MINUTES" -ge 60 ] && [ "$MINUTES" -le 10080 ] \
    || refuse invalid_expires "the time is not 60 to 10080 whole minutes."
[[ "${#RAW_ALLOW}" -le 400 && "$RAW_ALLOW" =~ ^[0-9A-Fa-f.:,]+$ && "$RAW_ALLOW" != ,* && "$RAW_ALLOW" != *, && "$RAW_ALLOW" != *,,* ]] \
    || refuse invalid_allow "the manager addresses are missing or not a list of IP addresses."
ALLOW=""
IFS=, read -r -a ITEMS <<< "$RAW_ALLOW"
[ "${#ITEMS[@]}" -le 8 ] || refuse invalid_allow "more than 8 manager addresses."
for item in "${ITEMS[@]}"; do
    [[ "$item" != *.*:* && "$item" != *:*.* ]] && address=$(norm_ip "$item") && usable_manager "$address" \
        || refuse invalid_allow "one of the manager addresses is not a usable IPv4 or IPv6 address."
    allowed "$address" || ALLOW="${ALLOW:+$ALLOW }$address"
done

# --- This host -----------------------------------------------------------------------------------------------------
if [ -e "$OSSEC/bin/wazuh-analysisd" ] || [ -e "$OSSEC/bin/ossec-analysisd" ] || [ -e "$OSSEC/bin/wazuh-remoted" ]; then
    refuse is_manager "this machine is a Wazuh manager."
fi
LOCAL_ADDRESSES=""
for a in $(ip -o addr show 2>/dev/null | awk '$3 == "inet" || $3 == "inet6" { sub(/\/.*/, "", $4); print $4 }'); do
    a=$(norm_ip "$a") && LOCAL_ADDRESSES="$LOCAL_ADDRESSES $a"
done
for a in $ALLOW; do
    case "$LOCAL_ADDRESSES " in *" $a "*) refuse is_manager "a manager address is this machine's own address." ;; esac
done
# The timer is what guarantees the release, so there is no isolation without systemd.
[ -d "$R/run/systemd/system" ] && command -v systemctl >/dev/null 2>&1 || refuse unsupported_os "systemd is not running here."
[ -r "$RELEASE" ] && bash -n "$RELEASE" 2>/dev/null || refuse release_missing "nixguard-release-host.sh is not next to this script."

# The manager this agent is talking to right now, whatever its configuration or the request says.
PEER=""; PEER_SEEN=0; PEER_1514=0
while read -r peer; do
    PEER_SEEN=1
    [ "${peer##*:}" = 1514 ] || continue
    PEER_1514=1
    address="${peer%:*}"; address="${address#[}"
    address=$(norm_ip "${address%]}") || continue
    log_msg "The agent is connected to $address:1514."
    if allowed "$address"; then PEER="$address"; break; fi
done < <(ss -tnp state established 2>/dev/null | awk '/"wazuh-agentd"/ { print $4 }')
[ "$PEER_SEEN" = 1 ] || refuse agent_not_connected "the agent has no open connection to its manager; try again when it does."
[ "$PEER_1514" = 1 ] || refuse manager_port "the agent talks to its manager on another port than 1514."
[ -n "$PEER" ] || refuse manager_mismatch "the agent's own manager is not one of the allowed addresses, so isolating would cut it off."

# The names in the agent's configuration, and which allowed address each will be pinned to.
CONFIGURED=$(sed -e 's/<!--.*-->//g' "$OSSEC/etc/ossec.conf" 2>/dev/null | awk '
    /<client>/ { inside = 1 }
    inside { line = $0
             while (match(line, /<address>[^<]*<\/address>/)) {
                 value = substr(line, RSTART + 9, RLENGTH - 19); gsub(/[ \t\r]/, "", value); print value
                 line = substr(line, RSTART + RLENGTH) } }
    /<\/client>/ { inside = 0 }')
[ -n "$CONFIGURED" ] || refuse agent_config_unreadable "no manager address found in the agent's ossec.conf."
resolve() { timeout 10 getent ahosts "$1" 2>/dev/null | awk '{ print $1 }' | sort -u; }
PINS=""; NAMES=""; CAN_RECONNECT=0
while read -r name; do
    if address=$(norm_ip "$name"); then
        allowed "$address" && CAN_RECONNECT=1
        continue
    fi
    [[ "$name" =~ ^[A-Za-z0-9]([A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$ ]] || refuse agent_config_unreadable "a manager name in ossec.conf is not a host name."
    pinned=0
    for a in $(resolve "$name"); do
        a=$(norm_ip "$a") && allowed "$a" && { PINS="$PINS$a $name $MARK"$'\n'; pinned=1; }
    done
    if [ "$pinned" = 0 ] && [ "$(wc -l <<< "$CONFIGURED")" = 1 ]; then PINS="$PEER $name $MARK"$'\n'; pinned=1; fi
    if [ "$pinned" = 1 ]; then NAMES="$NAMES $name"; CAN_RECONNECT=1; fi
done <<< "$CONFIGURED"
[ "$CAN_RECONNECT" = 1 ] || refuse manager_mismatch "no manager in the agent's ossec.conf leads to an allowed address, so it could not reconnect."

manager_answers() { timeout 5 bash -c 'exec 3<>"/dev/tcp/$1/1514"' _ "$PEER" 2>/dev/null; }
manager_answers || refuse manager_unreachable "no TCP connection to $PEER:1514 even before isolating."

# --- Rules ---------------------------------------------------------------------------------------------------------
MANAGERS4=""; MANAGERS6=""
for a in $ALLOW; do case "$a" in *:*) MANAGERS6="${MANAGERS6:+$MANAGERS6 }$a" ;; *) MANAGERS4="${MANAGERS4:+$MANAGERS4 }$a" ;; esac; done

# The first two lines replace an older copy of the table in the same commit. Output is filtered after NAT (priority
# 300), so a redirect of the manager's address to another host does not get through.
render_nft() {
    echo "table inet $TABLE"
    echo "delete table inet $TABLE"
    echo "table inet $TABLE {"
    echo "  chain input {"
    echo "    type filter hook input priority 0; policy drop;"
    echo "    iifname \"lo\" accept"
    [ -n "$MANAGERS4" ] && echo "    ip saddr { ${MANAGERS4// /, } } tcp sport { 1514, 1515 } tcp flags & (syn | ack) != syn accept"
    [ -n "$MANAGERS6" ] && echo "    ip6 saddr { ${MANAGERS6// /, } } tcp sport { 1514, 1515 } tcp flags & (syn | ack) != syn accept"
    echo "    meta nfproto ipv4 udp sport 67 udp dport 68 accept"
    echo "    meta nfproto ipv6 udp sport 547 udp dport 546 accept"
    echo "    icmp type 3 icmp code 4 accept"
    echo "    icmpv6 type 2 accept"
    echo "    icmpv6 type { 133, 134, 135, 136 } ip6 hoplimit 255 accept"
    echo "    icmpv6 type { 130, 131, 132, 143 } ip6 hoplimit 1 accept"
    echo "  }"
    echo "  chain output {"
    echo "    type filter hook output priority 300; policy drop;"
    echo "    oifname \"lo\" accept"
    [ -n "$MANAGERS4" ] && echo "    ip daddr { ${MANAGERS4// /, } } tcp dport { 1514, 1515 } accept"
    [ -n "$MANAGERS6" ] && echo "    ip6 daddr { ${MANAGERS6// /, } } tcp dport { 1514, 1515 } accept"
    echo "    meta nfproto ipv4 udp sport 68 udp dport 67 accept"
    echo "    meta nfproto ipv6 udp sport 546 udp dport 547 accept"
    echo "    icmpv6 type { 133, 134, 135, 136 } ip6 hoplimit 255 accept"
    echo "    icmpv6 type { 130, 131, 132, 143 } ip6 hoplimit 1 accept"
    echo "  }"
    echo "  chain forward {"
    echo "    type filter hook forward priority 0; policy drop;"
    echo "  }"
    echo "}"
}
render_ipt() { # <4|6>: the same rules as iptables-restore lines; nixguard-release-host.sh adds the jumps
    local in=NIXGUARD-ISOLATE out=NIXGUARD-ISOLATE-OUT fwd=NIXGUARD-ISOLATE-FWD a port t managers="$MANAGERS4"
    [ "$1" = 6 ] && managers="$MANAGERS6"
    echo ":$in - [0:0]"; echo ":$out - [0:0]"; echo ":$fwd - [0:0]"
    echo "-A $in -i lo -j ACCEPT"
    echo "-A $out -o lo -j ACCEPT"
    for a in $managers; do for port in 1514 1515; do
        echo "-A $in -s $a -p tcp -m tcp --sport $port ! --tcp-flags SYN,ACK SYN -j ACCEPT"
        echo "-A $out -d $a -p tcp -m tcp --dport $port -j ACCEPT"
    done; done
    if [ "$1" = 4 ]; then
        echo "-A $in -p udp -m udp --sport 67 --dport 68 -j ACCEPT"
        echo "-A $out -p udp -m udp --sport 68 --dport 67 -j ACCEPT"
        echo "-A $in -p icmp -m icmp --icmp-type 3/4 -j ACCEPT"
    else
        echo "-A $in -p udp -m udp --sport 547 --dport 546 -j ACCEPT"
        echo "-A $out -p udp -m udp --sport 546 --dport 547 -j ACCEPT"
        echo "-A $in -p ipv6-icmp -m icmp6 --icmpv6-type 2 -j ACCEPT"
        for t in 133 134 135 136; do
            echo "-A $in -p ipv6-icmp -m icmp6 --icmpv6-type $t -m hl --hl-eq 255 -j ACCEPT"
            echo "-A $out -p ipv6-icmp -m icmp6 --icmpv6-type $t -m hl --hl-eq 255 -j ACCEPT"
        done
        for t in 130 131 132 143; do
            echo "-A $in -p ipv6-icmp -m icmp6 --icmpv6-type $t -m hl --hl-eq 1 -j ACCEPT"
            echo "-A $out -p ipv6-icmp -m icmp6 --icmpv6-type $t -m hl --hl-eq 1 -j ACCEPT"
        done
    fi
    echo "-A $in -j DROP"; echo "-A $out -j DROP"; echo "-A $fwd -j DROP"
}
ipt_accepts() { # <tool> <file>: a dry run
    command -v "$1" >/dev/null 2>&1 && command -v "$1-restore" >/dev/null 2>&1 \
        && printf '*filter\n%s\nCOMMIT\n' "$(cat "$2")" | timeout 30 "$1-restore" -n --test 2>/dev/null
}

# --- Apply ---------------------------------------------------------------------------------------------------------
exec 9> "$R/run/nixguard-isolate.lock" && flock -w 60 9 || refuse busy "another isolate or release is still running."
LOCKED=1
rm -rf "$R/run/nixguard-isolate.work"
mkdir "$WORK" || refuse error "no temporary folder."

PHASE=$(head -1 "$STATE/phase" 2>/dev/null)
case "$PHASE" in
    isolated|extending) AGAIN=1 ;;
    *)  AGAIN=0
        # Left over from a run that died, or whose state was lost: start clean.
        if [ -d "$STATE" ] || { command -v nft >/dev/null 2>&1 && nft list table inet "$TABLE" >/dev/null 2>&1; }; then
            bash "$RELEASE" --rollback || refuse cleanup_failed "an older isolation could not be removed."
        fi ;;
esac

# An "isolate again" stays with the firewall tool of the first time.
BACKEND=""
if ! { [ "$AGAIN" = 1 ] && [ -e "$STATE/rules.v4" ]; }; then
    render_nft > "$WORK/rules.nft"
    if command -v nft >/dev/null 2>&1 && timeout 30 nft -c -f "$WORK/rules.nft" 2>/dev/null; then BACKEND=nftables
    else rm -f "$R/run/nixguard-isolate.work/rules.nft"; fi
fi
if [ -z "$BACKEND" ] && ! { [ "$AGAIN" = 1 ] && [ -e "$STATE/rules.nft" ]; }; then
    render_ipt 4 > "$WORK/rules.v4"; render_ipt 6 > "$WORK/rules.v6"
    if ipt_accepts iptables "$WORK/rules.v4" && { [ ! -e "$PROC/net/if_inet6" ] || ipt_accepts ip6tables "$WORK/rules.v6"; }; then BACKEND=iptables; fi
fi
[ -n "$BACKEND" ] || refuse unsupported_firewall "neither nftables nor iptables (with ip6tables where IPv6 is on) takes the rules."

NOW=$(date +%s)
EXPIRES_AT=$((NOW + MINUTES * 60))
save_times() { put minutes "$MINUTES" && put expires_at "$EXPIRES_AT" && put ticks 0 && put run "$RUN_ID"; }
install_release() { cp "$RELEASE" "$STATE/release.new" && chmod 700 "$STATE/release.new" && mv -f "$STATE/release.new" "$STATE/nixguard-release-host.sh"; }
schedule() {
    local script="/var/lib/nixguard-isolate/nixguard-release-host.sh"
    cat > "$UNITS/nixguard-isolate.service" <<UNIT || return 1
[Unit]
Description=NixGuard: keep this host isolated until its time is up, then release it

[Service]
Type=oneshot
ExecStart=/bin/bash $script --tick
UNIT
    cat > "$UNITS/nixguard-isolate.timer" <<UNIT || return 1
[Unit]
Description=NixGuard: check the isolation of this host every minute

[Timer]
OnBootSec=60
OnActiveSec=60
OnUnitActiveSec=60
AccuracySec=5

[Install]
WantedBy=timers.target
UNIT
    # After the services that flush or load firewall rules at boot, before any network interface is configured.
    cat > "$UNITS/nixguard-isolate-boot.service" <<UNIT || return 1
[Unit]
Description=NixGuard: isolate this host again after a reboot
DefaultDependencies=no
RequiresMountsFor=/var/lib/nixguard-isolate /var/ossec
After=local-fs.target nftables.service iptables.service ip6tables.service netfilter-persistent.service ufw.service
Wants=network-pre.target
Before=network-pre.target shutdown.target
Conflicts=shutdown.target

[Service]
Type=oneshot
ExecStart=/bin/bash $script --boot

[Install]
WantedBy=multi-user.target
UNIT
    chmod 644 "$UNITS/nixguard-isolate.service" "$UNITS/nixguard-isolate.timer" "$UNITS/nixguard-isolate-boot.service"
    systemctl daemon-reload >/dev/null 2>&1
    systemctl enable nixguard-isolate-boot.service >/dev/null 2>&1 || return 1
    systemctl enable --now nixguard-isolate.timer >/dev/null 2>&1 || return 1
    systemctl is-active --quiet nixguard-isolate.timer
}
pin_hosts() {
    [ -n "$PINS" ] || return 0
    [ -e "$HOSTS" ] && cat "$HOSTS" 2>/dev/null > "$STATE/hosts.orig" || return 1
    { cat "$STATE/hosts.orig"; [ -z "$(tail -c1 "$STATE/hosts.orig")" ] || echo; printf '%s' "$PINS"; } > "$STATE/hosts.pinned" || return 1
    cat "$STATE/hosts.pinned" 2>/dev/null > "$HOSTS" && cmp -s "$HOSTS" "$STATE/hosts.pinned"
}
names_resolve() { # with DNS cut off: every name still leads to allowed addresses only
    local name a found
    for name in $NAMES; do
        found=0
        for a in $(resolve "$name"); do a=$(norm_ip "$a") && allowed "$a" || return 1; found=1; done
        [ "$found" = 1 ] || return 1
    done
}
# A new connection must get through, not only the open one.
manager_still_answers() { local _i; for _i in 1 2 3; do manager_answers && return 0; sleep 1; done; return 1; }
# The rules already stop every packet of other connections. This also closes them here, so that an idle one cannot
# wake up after the release. Best effort: it needs a kernel with INET_DIAG_DESTROY.
cut_sessions() {
    local filter="not dst 127.0.0.0/8 and not dst [::1]" a
    for a in $ALLOW $LOCAL_ADDRESSES; do
        case "$a" in *:*) filter="$filter and not dst [$a]" ;; *) filter="$filter and not dst $a" ;; esac
    done
    timeout 30 ss -K -tn state connected "$filter" >/dev/null 2>&1
}

if [ "$AGAIN" = 1 ]; then
    # Isolated already: the rules are replaced in one commit (the manager list may differ) and the time is extended,
    # never shortened. What was saved from before the first isolation stays as it is. On any failure the host stays
    # isolated as it was, with its old end.
    OLD=$(head -1 "$STATE/expires_at" 2>/dev/null)
    if [[ "$OLD" =~ ^[1-9][0-9]{0,11}$ ]] && [ "$OLD" -gt "$EXPIRES_AT" ] && [ "$OLD" -le $((NOW + 10080 * 60)) ]; then
        EXPIRES_AT="$OLD"; MINUTES=$(((OLD - NOW + 59) / 60))
    fi
    keep_old() { # <reason> <log text>
        log_msg "Error: $2 This host stays isolated as it was."
        bash "$RELEASE" --restore-previous || log_msg "Error: the older rules did not load; the timer keeps trying."
        emit_result failure "$1"; exit 1
    }
    if [ ! -d "$STATE/previous" ]; then
        rm -rf "$R/var/lib/nixguard-isolate/previous.new"
        mkdir "$STATE/previous.new" && cp -p "$STATE"/rules.* "$STATE/previous.new/" && mv "$STATE/previous.new" "$STATE/previous" \
            || refuse error "could not save the rules in use."
    fi
    put phase extending
    mv -f "$WORK"/rules.* "$STATE/"
    install_release && schedule || keep_old schedule_failed "the release timer could not be started."
    bash "$RELEASE" --load || keep_old rules_failed "the new rules did not load."
    manager_still_answers || keep_old manager_unreachable "no connection to the manager with the new rules."
    names_resolve || keep_old manager_name_unresolved "the manager's name does not lead to an allowed address."
    save_times || keep_old error "could not save the new end."
    put phase isolated && rm -rf "$R/var/lib/nixguard-isolate/previous"
    cut_sessions
    log_msg "This host was isolated already; it now stays so for $MINUTES minutes."
    emit_result success already_isolated
    exit 0
fi

APPLYING=1
mkdir -p "$STATE" && chmod 700 "$STATE" && put phase applying && save_times && mv -f "$WORK"/rules.* "$STATE/" && install_release \
    || roll_back error "could not save the state."
schedule || roll_back schedule_failed "the release timer could not be started."
sync
pin_hosts || roll_back hosts_pin_failed "could not write the manager's name to /etc/hosts."
bash "$RELEASE" --load || roll_back rules_failed "the rules did not load."
manager_still_answers || roll_back manager_unreachable "no connection to the manager with the rules in place."
names_resolve || roll_back manager_name_unresolved "the manager's name does not lead to an allowed address without DNS."
put phase isolated || roll_back error "could not save the state."
APPLYING=0
cut_sessions
log_msg "This host is isolated ($BACKEND): only $ALLOW on ports 1514 and 1515, for $MINUTES minutes."
emit_result success isolated
exit 0
