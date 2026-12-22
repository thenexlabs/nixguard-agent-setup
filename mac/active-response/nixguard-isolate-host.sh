#!/bin/bash
# Wazuh Active Response script: cuts this Mac off the network except for its own Wazuh manager.
# NixGuard runs it as "!nixguard-isolate-host.sh" with extra_args [<allow>, <run id>, <minutes>]:
#   allow    the manager's addresses: 1 to 8 IPv4 or IPv6 literals separated by commas
#   run id   ngr-<20 hex>, echoed in the result line
#   minutes  60 to 10080: when this Mac releases itself. Left out: 1440 (24 hours). There is no isolation without an
#            end, because a Mac that lost its manager could never be told to release.
# nixguard-release-host.sh ends it, and has the timer, the clean-up and the reboot handling. Both are described in
# README.md, "Isolate a host".
#
# What passes while isolated: loopback; TCP to the manager's ports 1514 and 1515 and the replies (never a new
# connection from the manager); DHCP; IPv6 neighbour discovery; "packet too big" errors. Everything else is blocked in
# and out. No rule keeps state and all existing states are dropped, so a connection an attacker already had ends too.
# DNS does not pass, because it is an easy way to carry data out. An agent configured with a manager name keeps working
# because the name is pinned in /etc/hosts for the time of the isolation.
#
# Order, so that no crash or mistake can strand the Mac: check everything and refuse (nothing changed) - save the state
# - start the LaunchDaemon that releases - pin the name - load the rules - connect to the manager - and if that fails,
# take it all back at once.
#
# Works with the bash 3.2 that macOS has. Tests: tests/mac-isolate.test.sh (a fake pfctl) and
# tests/real/isolate_real.py (a real Mac).
set -u

R="${NIXGUARD_ISOLATE_ROOT:-}" # tests only
[ -n "$R" ] || PATH="/usr/bin:/bin:/usr/sbin:/sbin" # never /usr/local or Homebrew: users can write there
umask 077
OSSEC="$R/Library/Ossec"
LOG_FILE="${NIXGUARD_AR_LOG:-$OSSEC/logs/active-responses.log}"
STATE="$R/var/db/nixguard-isolate"
HOSTS="$R/etc/hosts"
LABEL="com.nixguard.isolate"
PLIST="$R/Library/LaunchDaemons/$LABEL.plist"
MARK="# nixguard-isolate"
ANCHOR="nixguard/isolate"
RELEASE="$(cd "$(dirname "$0")" && pwd)/nixguard-release-host.sh"

RUN_ID=""; TARGET=""; EMITTED=0; APPLYING=0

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
command -v pfctl >/dev/null 2>&1 || refuse unsupported_os "pfctl is not here: this is not macOS."
for tool in perl lsof ifconfig nc launchctl dscacheutil awk sed grep cmp; do
    command -v "$tool" >/dev/null 2>&1 || refuse not_installed "this script needs $tool."
done
# One argument per line; anything that is not a short plain word becomes "?", which every check below refuses. perl,
# not jq: jq comes from Homebrew, whose folder users can write to, and this runs as root on a hacked Mac.
ARGS=$(perl -MJSON::PP -e 'my $a = decode_json(<STDIN>)->{parameters}{extra_args}; for (ref $a eq "ARRAY" ? @$a : ()) { print((defined $_ && !ref $_ && /\A[0-9A-Za-z.:,-]{0,400}\z/) ? "$_\n" : "?\n") }' <<< "$INPUT_JSON" 2>/dev/null)
RAW_ALLOW=$(sed -n 1p <<< "$ARGS"); RAW_RUN=$(sed -n 2p <<< "$ARGS"); RAW_EXPIRES=$(sed -n 3p <<< "$ARGS")
[[ "$RAW_RUN" =~ ^ngr-[a-f0-9]{20}$ ]] || refuse invalid_run "the run id is not ngr-<20 hex>."
RUN_ID="$RAW_RUN"
[ -z "$(sed -n '4,$p' <<< "$ARGS")" ] || refuse invalid_args "more arguments than this script knows."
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

# --- This Mac ------------------------------------------------------------------------------------------------------
if [ -e "$OSSEC/bin/wazuh-analysisd" ] || [ -e "$OSSEC/bin/ossec-analysisd" ] || [ -e "$OSSEC/bin/wazuh-remoted" ]; then
    refuse is_manager "this machine is a Wazuh manager."
fi
LOCAL_ADDRESSES=""
for a in $(ifconfig -a 2>/dev/null | awk '$1 == "inet" || $1 == "inet6" { sub(/%.*/, "", $2); print $2 }'); do
    a=$(norm_ip "$a") && LOCAL_ADDRESSES="$LOCAL_ADDRESSES $a"
done
for a in $ALLOW; do
    case "$LOCAL_ADDRESSES " in *" $a "*) refuse is_manager "a manager address is this machine's own address." ;; esac
done
[ -r "$RELEASE" ] && bash -n "$RELEASE" 2>/dev/null || refuse release_missing "nixguard-release-host.sh is not next to this script."
# pf does not look at an interface that is set to "skip", so the rules could not hold there.
if pfctl -s Interfaces -v 2>/dev/null | grep '(skip)' | grep -v '^[[:space:]]*lo[0-9]* ' >/dev/null; then
    refuse firewall_not_enforceable "pf is set to skip a network interface."
fi

# The manager this agent is talking to right now, whatever its configuration or the request says.
PEER=""; PEER_SEEN=0; PEER_1514=0
for peer in $(lsof -nP -a -c wazuh-agentd -iTCP -sTCP:ESTABLISHED -Fn 2>/dev/null | sed -n 's/^n.*->//p'); do
    PEER_SEEN=1
    [ "${peer##*:}" = 1514 ] || continue
    PEER_1514=1
    address="${peer%:*}"; address="${address#[}"
    address=$(norm_ip "${address%]}") || continue
    log_msg "The agent is connected to $address:1514."
    if allowed "$address"; then PEER="$address"; break; fi
done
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
resolve() { dscacheutil -q host -a name "$1" 2>/dev/null | awk '$1 == "ip_address:" || $1 == "ipv6_address:" { print $2 }' | sort -u; }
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

manager_answers() { nc -z -G 5 "$PEER" 1514 >/dev/null 2>&1; }
manager_answers || refuse manager_unreachable "no TCP connection to $PEER:1514 even before isolating."

# --- Rules ---------------------------------------------------------------------------------------------------------
# DHCP goes out only from a socket of root: on macOS any user may use port 68. "return" on the last outgoing rule
# answers this Mac's own programs with a reset, which closes their old connections.
render_pf() {
    local a family
    echo "pass quick on lo0 all no state"
    for a in $ALLOW; do
        family=inet; case "$a" in *:*) family=inet6 ;; esac
        echo "pass out quick $family proto tcp from any to $a port { 1514, 1515 } flags any no state"
        echo "block drop in quick $family proto tcp from $a port { 1514, 1515 } to any flags S/SA"
        echo "pass in quick $family proto tcp from $a port { 1514, 1515 } to any flags any no state"
    done
    echo "pass out quick inet proto udp from any port 68 to any port 67 user root no state"
    echo "pass in quick inet proto udp from any port 67 to any port 68 no state"
    echo "pass out quick inet6 proto udp from any port 546 to any port 547 user root no state"
    echo "pass in quick inet6 proto udp from any port 547 to any port 546 no state"
    echo "pass in quick inet proto icmp all icmp-type 3 code 4 no state"
    echo "pass in quick inet6 proto ipv6-icmp all icmp6-type 2 no state"
    echo "pass quick inet6 proto ipv6-icmp all icmp6-type { 133, 134, 135, 136 } no state"
    echo "pass quick inet6 proto ipv6-icmp all icmp6-type { 130, 131, 132, 143 } no state allow-opts"
    echo "block drop in quick all"
    echo "block return out quick all"
}

# --- Apply ---------------------------------------------------------------------------------------------------------
# flock(2) on file descriptor 9, which this shell keeps open: macOS has no flock command, but it has perl.
exec 9> "$R/var/db/nixguard-isolate.lock" \
    && perl -e 'open(my $f, ">&=", 9) or exit 1; for (0 .. 60) { flock($f, 6) and exit 0; sleep 1 } exit 1' 2>/dev/null \
    || refuse busy "another isolate or release is still running."

RULES=$(render_pf)
pfctl -q -n -a "$ANCHOR" -f - <<< "$RULES" 2>/dev/null || refuse unsupported_firewall "this Mac's pf does not take the rules."

PHASE=$(head -1 "$STATE/phase" 2>/dev/null)
case "$PHASE" in
    isolated|extending) AGAIN=1 ;;
    *)  AGAIN=0
        # Left over from a run that died, or whose state was lost: start clean.
        if [ -d "$STATE" ] || [ -n "$(pfctl -a "$ANCHOR" -sr 2>/dev/null)" ]; then
            bash "$RELEASE" --rollback || refuse cleanup_failed "an older isolation could not be removed."
        fi ;;
esac

NOW=$(date +%s)
EXPIRES_AT=$((NOW + MINUTES * 60))
save_times() { put minutes "$MINUTES" && put expires_at "$EXPIRES_AT" && put ticks 0 && put run "$RUN_ID"; }
install_release() { cp "$RELEASE" "$STATE/release.new" && chmod 700 "$STATE/release.new" && mv -f "$STATE/release.new" "$STATE/nixguard-release-host.sh"; }
scheduled() { launchctl print "system/$LABEL" >/dev/null 2>&1; }
schedule() {
    cat > "$PLIST" <<XML || return 1
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>$LABEL</string>
    <key>ProgramArguments</key>
    <array><string>/bin/bash</string><string>/var/db/nixguard-isolate/nixguard-release-host.sh</string><string>--tick</string></array>
    <key>RunAtLoad</key><true/>
    <key>StartInterval</key><integer>60</integer>
    <key>StandardErrorPath</key><string>/dev/null</string>
    <key>StandardOutPath</key><string>/dev/null</string>
</dict>
</plist>
XML
    chmod 644 "$PLIST" && chown 0:0 "$PLIST" || return 1
    scheduled && return 0
    launchctl enable "system/$LABEL" >/dev/null 2>&1
    launchctl bootstrap system "$PLIST" >/dev/null 2>&1
    scheduled
}
flush_dns_cache() { dscacheutil -flushcache >/dev/null 2>&1; killall -HUP mDNSResponder >/dev/null 2>&1; return 0; }
pin_hosts() {
    [ -n "$PINS" ] || return 0
    [ -e "$HOSTS" ] && cat "$HOSTS" 2>/dev/null > "$STATE/hosts.orig" || return 1
    { cat "$STATE/hosts.orig"; [ -z "$(tail -c1 "$STATE/hosts.orig")" ] || echo; printf '%s' "$PINS"; } > "$STATE/hosts.pinned" || return 1
    cat "$STATE/hosts.pinned" 2>/dev/null > "$HOSTS" && cmp -s "$HOSTS" "$STATE/hosts.pinned" && flush_dns_cache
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

if [ "$AGAIN" = 1 ]; then
    # Isolated already: the rules are replaced in one commit (the manager list may differ) and the time is extended,
    # never shortened. What was saved from before the first isolation stays as it is. On any failure the Mac stays
    # isolated as it was, with its old end.
    OLD=$(head -1 "$STATE/expires_at" 2>/dev/null)
    if [[ "$OLD" =~ ^[1-9][0-9]{0,11}$ ]] && [ "$OLD" -gt "$EXPIRES_AT" ] && [ "$OLD" -le $((NOW + 10080 * 60)) ]; then
        EXPIRES_AT="$OLD"; MINUTES=$(((OLD - NOW + 59) / 60))
    fi
    keep_old() { # <reason> <log text>
        log_msg "Error: $2 This Mac stays isolated as it was."
        bash "$RELEASE" --restore-previous || log_msg "Error: the older rules did not load; the timer keeps trying."
        emit_result failure "$1"; exit 1
    }
    if [ ! -s "$STATE/previous.pf" ]; then
        cp "$STATE/rules.pf" "$STATE/previous.new" && mv -f "$STATE/previous.new" "$STATE/previous.pf" || refuse error "could not save the rules in use."
    fi
    put phase extending
    put rules.pf "$RULES"
    install_release && schedule || keep_old schedule_failed "the LaunchDaemon that releases could not be started."
    bash "$RELEASE" --load || keep_old rules_failed "the new rules did not load."
    manager_still_answers || keep_old manager_unreachable "no connection to the manager with the new rules."
    names_resolve || keep_old manager_name_unresolved "the manager's name does not lead to an allowed address."
    save_times || keep_old error "could not save the new end."
    put phase isolated && rm -f "$R/var/db/nixguard-isolate/previous.pf"
    log_msg "This Mac was isolated already; it now stays so for $MINUTES minutes."
    emit_result success already_isolated
    exit 0
fi

APPLYING=1
mkdir -p "$STATE" && chmod 700 "$STATE" && put phase applying && save_times && put rules.pf "$RULES" && install_release \
    || roll_back error "could not save the state."
schedule || roll_back schedule_failed "the LaunchDaemon that releases could not be started."
sync
pin_hosts || roll_back hosts_pin_failed "could not write the manager's name to /etc/hosts."
bash "$RELEASE" --load || roll_back rules_failed "the rules did not load."
manager_still_answers || roll_back manager_unreachable "no connection to the manager with the rules in place."
names_resolve || roll_back manager_name_unresolved "the manager's name does not lead to an allowed address without DNS."
put phase isolated || roll_back error "could not save the state."
APPLYING=0
log_msg "This Mac is isolated: only $ALLOW on ports 1514 and 1515, for $MINUTES minutes."
emit_result success isolated
exit 0
