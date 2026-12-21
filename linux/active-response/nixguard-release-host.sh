#!/bin/bash
# Wazuh Active Response script: ends the network isolation that nixguard-isolate-host.sh started on this Linux host.
# NixGuard runs it as "!nixguard-release-host.sh" with extra_args [<run id>]. By hand, as root on the machine itself:
#   bash /var/ossec/active-response/bin/nixguard-release-host.sh --local
#
# It removes only what NixGuard added, all of it recognisable without any saved state: the nftables table
# "inet nixguard_isolate" (or the iptables chains NIXGUARD-ISOLATE, -OUT and -FWD and the jumps to them), the lines
# marked "# nixguard-isolate" in /etc/hosts, the nixguard-isolate systemd units and /var/lib/nixguard-isolate. So it
# works when the state is missing or damaged, and running it twice is safe. Nobody else's rule is rewritten.
#
# nixguard-isolate-host.sh keeps a copy of this file in /var/lib/nixguard-isolate, outside the agent's folder, and a
# systemd timer runs that copy every minute (--tick), so isolation ends on time even if the agent is gone. The tick:
#   - releases when the time is up, by the clock or by minutes this machine has been awake, whichever comes first (NTP
#     is cut off while isolated, so the clock alone is not trusted);
#   - puts the rules back if something flushed them (an nftables.service or firewall reload);
#   - releases if nixguard-isolate-host.sh died half way, or if the state is damaged.
# At boot the same copy (--boot) puts the rules back before the network comes up: isolation survives a reboot.
#
# Tests: tests/linux-isolate.test.sh (fakes) and tests/linux-isolate-netns.test.sh (real nftables and iptables).
set -u

R="${NIXGUARD_ISOLATE_ROOT:-}" # tests only
[ -n "$R" ] || PATH="/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"
umask 077
LOG_FILE="${NIXGUARD_AR_LOG:-$R/var/ossec/logs/active-responses.log}"
STATE="$R/var/lib/nixguard-isolate"
HOSTS="$R/etc/hosts"
UNITS="$R/etc/systemd/system"
PROC="$R/proc"
MARK="# nixguard-isolate"
TABLE="nixguard_isolate"
# built-in chain : NixGuard's chain (iptables fallback)
HOOKS="INPUT:NIXGUARD-ISOLATE OUTPUT:NIXGUARD-ISOLATE-OUT FORWARD:NIXGUARD-ISOLATE-FWD"

RUN_ID=""; TARGET=""; EMITTED=0

log_msg() { echo "$(date '+%Y/%m/%d %H:%M:%S') nixguard-release-host: $1" >> "$LOG_FILE"; } 2>/dev/null

# Same line shape as nixguard-unblock-ip.sh (Wazuh's ar_log_json decoder; stock rule 657 matches "delete"). TARGET is
# the agent id (digits), RUN_ID matches ^ngr-[a-f0-9]{20}$ or is empty, the reason is a fixed word from this file.
emit_result() { # <success|failure> <reason>
    EMITTED=1
    echo "$(date '+%Y/%m/%d %H:%M:%S') active-response/bin/nixguard-release-host: {\"version\":1,\"command\":\"delete\",\"parameters\":{\"program\":\"nixguard-release-host\"},\"nixguard\":{\"action\":\"release-host\",\"target\":\"$TARGET\",\"run\":\"$RUN_ID\",\"result\":\"$1\",\"reason\":\"$2\"}}" >> "$LOG_FILE"
} 2>/dev/null

read_agent_id() { # the first field of client.keys; the key itself is never kept or logged
    local id="" _rest=""
    if [ -r "$R/var/ossec/etc/client.keys" ]; then read -r id _rest < "$R/var/ossec/etc/client.keys"; fi
    if [[ "$id" =~ ^[0-9]{3,10}$ ]]; then TARGET="$id"; fi
}

st() { head -c 64 "$STATE/$1" 2>/dev/null | head -1; }
put() { printf '%s\n' "$2" > "$STATE/$1.tmp" && mv -f "$STATE/$1.tmp" "$STATE/$1"; }

# --- Firewall ----------------------------------------------------------------------------------------------------
have() { command -v "$1" >/dev/null 2>&1; }
ipv6_on() { [ -e "$PROC/net/if_inet6" ]; }
ipt() { local tool="$1"; shift; timeout 30 "$tool" -w "$@" 2>/dev/null; }
ipt_tools() { echo iptables; if ipv6_on; then echo ip6tables; fi; }

# Whether to look at iptables at all: only listing it can create empty tables on some hosts, so not without a reason.
ipt_relevant() {
    [ -e "$STATE/rules.v4" ] && return 0
    [ -s "$STATE/rules.nft" ] && return 1
    have iptables || return 1
    have nft || return 0
    cat "$PROC/net/ip_tables_names" "$PROC/net/ip6_tables_names" 2>/dev/null | grep -qx filter && return 0
    timeout 30 nft list ruleset 2>/dev/null | grep 'NIXGUARD-ISOLATE' >/dev/null
}
nft_table_exists() { have nft && timeout 30 nft list table inet "$TABLE" >/dev/null 2>&1; }
ipt_rules_exist() { # [tool...]
    local t
    for t in "${@:-iptables}"; do have "$t" && ipt "$t" -S | grep 'NIXGUARD-ISOLATE' >/dev/null && return 0; done
    return 1
}
any_rules() { nft_table_exists || { ipt_relevant && ipt_rules_exist iptables ip6tables; }; }

ipt_load() { # <iptables|ip6tables> <file>: chains and jumps in one commit, so there is never a half-loaded state
    local tool="$1" pair n before="" jumps="" input
    for pair in $HOOKS; do
        n=$(ipt "$tool" -S "${pair%%:*}" | grep -cxF -- "-A ${pair%%:*} -j ${pair#*:}")
        while [ "$n" -gt 0 ]; do before="$before-D ${pair%%:*} -j ${pair#*:}"$'\n'; n=$((n - 1)); done
        jumps="$jumps-I ${pair%%:*} 1 -j ${pair#*:}"$'\n'
    done
    input="*filter
$(cat "$2")
$before${jumps}COMMIT"
    # iptables before 1.6.2 has no -w here.
    timeout 30 "$tool-restore" -w -n <<< "$input" 2>/dev/null || timeout 30 "$tool-restore" -n <<< "$input" 2>/dev/null
}
# What is loaded now, as text, to compare with what was loaded (the first rule of each built-in chain must be ours).
list_rules() {
    local tool pair
    if [ -s "$STATE/rules.nft" ]; then timeout 30 nft list table inet "$TABLE" 2>/dev/null; return; fi
    for tool in $(ipt_tools); do
        for pair in $HOOKS; do
            ipt "$tool" -S "${pair%%:*}" | sed -n '2p'
            ipt "$tool" -S "${pair#*:}"
        done
    done
}
in_place() {
    local want=3
    if [ -s "$STATE/rules.nft" ]; then
        [ "$(list_rules | grep -c 'policy drop;')" = 3 ]
    else
        ipv6_on && want=6
        [ "$(list_rules | grep -cE -- '^-A (INPUT|OUTPUT|FORWARD) -j NIXGUARD-ISOLATE(-OUT|-FWD)?$')" = "$want" ] \
            && [ "$(list_rules | grep -cE -- '^-A NIXGUARD-ISOLATE(-OUT|-FWD)? -j DROP$')" = "$want" ]
    fi
}
load_rules() { # loads the saved rules, reads them back and notes what they look like
    if [ -s "$STATE/rules.nft" ]; then
        timeout 30 nft -f "$STATE/rules.nft" 2>/dev/null || return 1
    elif [ -s "$STATE/rules.v4" ]; then
        ipt_load iptables "$STATE/rules.v4" || return 1
        if ipv6_on; then ipt_load ip6tables "$STATE/rules.v6" || return 1; fi
    else
        return 1
    fi
    in_place || return 1
    list_rules > "$STATE/loaded"
}
remove_rules() {
    local tool pair n
    if nft_table_exists; then timeout 30 nft delete table inet "$TABLE" 2>/dev/null; fi
    if ipt_relevant; then
        for tool in iptables ip6tables; do
            ipt_rules_exist "$tool" || continue
            for pair in $HOOKS; do
                n=0
                while [ "$n" -lt 50 ] && ipt "$tool" -C "${pair%%:*}" -j "${pair#*:}"; do
                    ipt "$tool" -D "${pair%%:*}" -j "${pair#*:}" || break
                    n=$((n + 1))
                done
                ipt "$tool" -F "${pair#*:}"; ipt "$tool" -X "${pair#*:}"
            done
        done
    fi
    ! any_rules
}

# --- /etc/hosts, the timer, the state ------------------------------------------------------------------------------
# Unchanged since we pinned the manager's name: the saved bytes go back. Changed meanwhile: only our lines come out.
unpin_hosts() {
    local rest
    grep -qF "$MARK" "$HOSTS" 2>/dev/null || return 0
    if [ -e "$STATE/hosts.orig" ] && cmp -s "$HOSTS" "$STATE/hosts.pinned"; then
        cat "$STATE/hosts.orig" > "$HOSTS"
    else
        rest=$(grep -vF "$MARK" "$HOSTS"; echo x) # the x keeps blank lines at the end
        printf '%s' "${rest%x}" > "$HOSTS"
    fi
}
unschedule() {
    [ -e "$UNITS/nixguard-isolate.timer" ] || [ -e "$UNITS/nixguard-isolate.service" ] || [ -e "$UNITS/nixguard-isolate-boot.service" ] || return 0
    systemctl disable --now nixguard-isolate.timer >/dev/null 2>&1
    systemctl disable nixguard-isolate-boot.service >/dev/null 2>&1
    rm -f "$R/etc/systemd/system/nixguard-isolate.timer" "$R/etc/systemd/system/nixguard-isolate.service" \
        "$R/etc/systemd/system/nixguard-isolate-boot.service"
    systemctl daemon-reload >/dev/null 2>&1
    return 0
}
clean_up() { unschedule; rm -rf "$R/var/lib/nixguard-isolate"; }

# Every release goes through here. The phase is written first, so a crash at any point is finished by the next tick
# (and never mistaken for an isolation whose rules went missing). The result line comes before the clean-up.
release() { # <reason> [quiet]
    [ -d "$STATE" ] && put phase releasing
    if ! remove_rules; then
        log_msg "Error: NixGuard's isolation rules are still loaded after removing them. The timer keeps trying."
        # The timer reports a failure once, not every minute.
        if [ "${2:-}" != quiet ] && [ ! -e "$STATE/failed" ]; then emit_result failure rules_still_present; fi
        [ "$MODE" = tick ] && [ -d "$STATE" ] && : > "$STATE/failed"
        return 1
    fi
    unpin_hosts || log_msg "Warning: could not take NixGuard's lines out of /etc/hosts."
    if [ "${2:-}" != quiet ]; then log_msg "This host is no longer isolated ($1)."; emit_result success "$1"; fi
    [ -d "$STATE" ] && put phase "done"
    clean_up
}

restore_previous() { # an "isolate again" that died or failed: the rules from before it
    [ -d "$STATE/previous" ] || return 0
    rm -f "$R/var/lib/nixguard-isolate/rules.nft" "$R/var/lib/nixguard-isolate/rules.v4" "$R/var/lib/nixguard-isolate/rules.v6"
    cp -p "$STATE/previous"/rules.* "$STATE/" && rm -rf "$R/var/lib/nixguard-isolate/previous"
}

time_is_up() { # 0 yes, 1 no, 2 the saved times cannot be read (a damaged state must not isolate for ever)
    local at minutes ticks
    at=$(st expires_at); minutes=$(st minutes); ticks=$(st ticks)
    [[ "$at" =~ ^[1-9][0-9]{0,11}$ && "$minutes" =~ ^[1-9][0-9]{0,5}$ && "$ticks" =~ ^(0|[1-9][0-9]{0,6})$ ]] || return 2
    [ "$(date +%s)" -ge "$at" ] || [ "$ticks" -ge "$minutes" ]
}

tick() {
    local _try
    RUN_ID=$(st run); [[ "$RUN_ID" =~ ^ngr-[a-f0-9]{20}$ ]] || RUN_ID=""
    case "$(st phase)" in
        isolated|extending) ;;
        applying) log_msg "nixguard-isolate-host stopped half way: releasing."; release interrupted; return ;;
        releasing) release released; return ;;
        done) clean_up; return ;;
        *) if any_rules; then log_msg "The isolation state is missing or damaged: releasing."; release state_lost
           else unpin_hosts; clean_up; fi
           return ;;
    esac
    time_is_up
    case $? in
        0) release expired; return ;;
        2) log_msg "The isolation state is damaged: releasing."; release state_lost; return ;;
    esac
    if [ "$(st phase)" = extending ]; then restore_previous; rm -f "$R/var/lib/nixguard-isolate/loaded"; put phase isolated; fi
    [ "$MODE" = tick ] && put ticks $(($(st ticks) + 1))
    if [ -s "$STATE/loaded" ] && [ "$(list_rules)" = "$(cat "$STATE/loaded")" ] && in_place; then return 0; fi
    for _try in 1 2 3; do
        if load_rules; then log_msg "Put the isolation rules back ($MODE)."; return 0; fi
        sleep 2
    done
    log_msg "Error: could not put the isolation rules back ($MODE)."
    [ "$MODE" = boot ] && return 1 # the timer tries again in a minute
    release isolation_lost
}

take_lock() { # <seconds>
    exec 9> "$R/run/nixguard-isolate.lock" || return 1
    flock -w "$1" 9
}

MODE="${1:-stdin}"; MODE="${MODE#--}"
read_agent_id
case "$MODE" in
    stdin|local|if-isolated)
        if [ "$MODE" = stdin ]; then
            INPUT_JSON=""
            read -r -t 30 INPUT_JSON
            if [ -z "$INPUT_JSON" ]; then emit_result failure no_input; exit 1; fi
            # Only the run id is read. A missing or malformed one does not stop a release.
            RAW_RUN=$(jq -r '[.parameters.extra_args[]? | strings | select(test("^ngr-[a-f0-9]{20}$"))][0] // empty' <<< "$INPUT_JSON" 2>/dev/null)
            if [[ "$RAW_RUN" =~ ^ngr-[a-f0-9]{20}$ ]]; then RUN_ID="$RAW_RUN"; fi
        fi
        if ! take_lock 60; then
            log_msg "Error: another isolate or release is still running."; emit_result failure busy; exit 1
        fi
        trap '[ "$EMITTED" = 1 ] || emit_result failure error' EXIT
        trap 'exit 1' HUP INT TERM
        case "$(st phase)" in isolated|extending|applying|releasing) KNOWN=1 ;; *) KNOWN=0 ;; esac
        if [ "$KNOWN" = 0 ] && ! any_rules; then
            unpin_hosts; clean_up
            if [ "$MODE" = if-isolated ]; then EMITTED=1; exit 0; fi
            log_msg "Notice: this host was not isolated."; emit_result success not_isolated; exit 0
        fi
        rm -f "$R/var/lib/nixguard-isolate/failed"
        release released ;;
    tick|boot)
        take_lock 0 || exit 0 # an isolate or release is running
        tick ;;
    # The rest are nixguard-isolate-host.sh's own calls; it holds the lock.
    load) load_rules ;;
    rollback) release rolled_back quiet ;;
    restore-previous) restore_previous && load_rules && put phase isolated ;;
    *) echo "Usage: $0 [--local]" >&2; exit 2 ;;
esac
