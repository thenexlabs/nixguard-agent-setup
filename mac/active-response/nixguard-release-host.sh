#!/bin/bash
# Wazuh Active Response script: ends the network isolation that nixguard-isolate-host.sh started on this Mac.
# NixGuard runs it as "!nixguard-release-host.sh" with extra_args [<run id>]. By hand, as root on the Mac itself:
#   bash /Library/Ossec/active-response/bin/nixguard-release-host.sh --local
#
# It removes only what NixGuard added, all of it recognisable without any saved state: the pf anchor "nixguard/isolate"
# and the one line of the main ruleset that refers to it, the lines marked "# nixguard-isolate" in /etc/hosts, the
# LaunchDaemon com.nixguard.isolate and /var/db/nixguard-isolate. Running it twice is safe.
#
# nixguard-isolate-host.sh keeps a copy of this file in /var/db/nixguard-isolate, outside the agent's folder, and the
# LaunchDaemon runs that copy at boot and every minute (--tick), so isolation ends on time even if the agent is gone.
# The tick releases when the time is up (by the clock, or by minutes this Mac has been awake, whichever comes first),
# puts the rules back after a reboot or after something reloaded pf, and releases if nixguard-isolate-host.sh died half
# way or the state is damaged.
#
# Works with the bash 3.2 that macOS has. Tests: tests/mac-isolate.test.sh (a fake pfctl) and
# tests/real/isolate_real.py (a real Mac).
set -u

R="${NIXGUARD_ISOLATE_ROOT:-}" # tests only
[ -n "$R" ] || PATH="/usr/bin:/bin:/usr/sbin:/sbin" # never /usr/local or Homebrew: users can write there
umask 077
LOG_FILE="${NIXGUARD_AR_LOG:-$R/Library/Ossec/logs/active-responses.log}"
STATE="$R/var/db/nixguard-isolate"
HOSTS="$R/etc/hosts"
LABEL="com.nixguard.isolate"
MARK="# nixguard-isolate"
ANCHOR="nixguard/isolate"
ANCHOR_RE="^anchor \"$ANCHOR\"( all)?\$"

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
    if [ -r "$R/Library/Ossec/etc/client.keys" ]; then read -r id _rest < "$R/Library/Ossec/etc/client.keys"; fi
    if [[ "$id" =~ ^[0-9]{3,10}$ ]]; then TARGET="$id"; fi
}

st() { head -c 64 "$STATE/$1" 2>/dev/null | head -1; }
put() { printf '%s\n' "$2" > "$STATE/$1.tmp" && mv -f "$STATE/$1.tmp" "$STATE/$1"; }

# --- pf ------------------------------------------------------------------------------------------------------------
# The rules live in an anchor, and an anchor does nothing until the main ruleset refers to it, so one line goes in front
# of the main ruleset's filter rules. pfctl -R replaces filter and scrub rules only: nat, rdr and options stay.
pf() { pfctl "$@" 2>/dev/null; }
main_rules() { pf -sr; }
anchor_rules() { pf -a "$ANCHOR" -sr; }
pf_enabled() { pf -s info | grep '^Status: Enabled' >/dev/null; }
load_main() { # stdin: scrub and filter rules. dummynet lines are kept where this pf has them.
    local rules scrub rest shaping
    rules=$(cat)
    scrub=$(grep -E '^(no )?scrub' <<< "$rules"); rest=$(grep -vE '^(no )?scrub' <<< "$rules")
    shaping=$(pf -s dummynet | grep '^dummynet')
    if [ -n "$shaping" ] && printf '%s\n' "$scrub" "$shaping" "$rest" | pf -q -n -R -f -; then
        printf '%s\n' "$scrub" "$shaping" "$rest" | pf -q -R -f -
    else
        printf '%s\n' "$scrub" "$rest" | pf -q -R -f -
    fi
}
# Ours must be the first filter rule: an earlier "pass quick" would win.
anchor_first() { [[ "$(main_rules | grep -vE '^(no )?scrub' | head -1)" =~ $ANCHOR_RE ]]; }
anchor_whole() { [ "$(anchor_rules | grep -cE '^block (drop in|return out) quick all$')" = 2 ]; }
in_place() { pf_enabled && anchor_first && anchor_whole; }
any_rules() { [ -n "$(anchor_rules)" ] || main_rules | grep -E "$ANCHOR_RE" >/dev/null; }

load_rules() { # loads the saved rules, turns pf on, reads it all back and cuts what was open
    local main token
    [ -s "$STATE/rules.pf" ] || return 1
    pf -q -a "$ANCHOR" -f "$STATE/rules.pf" || return 1
    anchor_whole || return 1
    if ! anchor_first; then
        main=$(main_rules | grep -vE "$ANCHOR_RE")
        printf '%s\n' "$main" > "$STATE/main.orig"
        { grep -E '^(no )?scrub' <<< "$main"; echo "anchor \"$ANCHOR\" all"; grep -vE '^(no )?scrub' <<< "$main"; } | load_main || return 1
        main_rules > "$STATE/main.isolated"
    fi
    if [ ! -s "$STATE/token" ] || ! pf_enabled; then
        # -E counts who needs pf; -X with our token gives back only our part, so pf stays on if anyone else uses it.
        token=$(pfctl -E 2>&1 | sed -n 's/^Token : \([0-9][0-9]*\)$/\1/p')
        [ -z "$token" ] || put token "$token"
    fi
    in_place || return 1
    pf -q -F states # a state lets its packets pass without looking at any rule
    anchor_rules > "$STATE/loaded"
}
remove_rules() {
    local main token
    main=$(main_rules)
    if grep -E "$ANCHOR_RE" <<< "$main" >/dev/null; then
        # Unchanged since we added our line: the saved rules go back. Changed meanwhile: only our line comes out.
        if [ -e "$STATE/main.orig" ] && [ "$main" = "$(cat "$STATE/main.isolated" 2>/dev/null)" ]; then load_main < "$STATE/main.orig"
        else grep -vE "$ANCHOR_RE" <<< "$main" | load_main; fi
    fi
    [ -z "$(anchor_rules)" ] || pf -q -a "$ANCHOR" -F rules
    any_rules && return 1
    token=$(st token)
    if [[ "$token" =~ ^[0-9]{1,20}$ ]]; then pf -q -X "$token"; rm -f "$R/var/db/nixguard-isolate/token"; fi
    return 0
}

# --- /etc/hosts, the timer, the state ------------------------------------------------------------------------------
unpin_hosts() {
    local rest
    grep -qF "$MARK" "$HOSTS" 2>/dev/null || return 0
    if [ -e "$STATE/hosts.orig" ] && cmp -s "$HOSTS" "$STATE/hosts.pinned"; then
        cat "$STATE/hosts.orig" > "$HOSTS"
    else
        rest=$(grep -vF "$MARK" "$HOSTS"; echo x) # the x keeps blank lines at the end
        printf '%s' "${rest%x}" > "$HOSTS"
    fi
    dscacheutil -flushcache >/dev/null 2>&1; killall -HUP mDNSResponder >/dev/null 2>&1
    return 0
}
# launchctl bootout stops this very script when the LaunchDaemon runs it, so it is always the last step.
clean_up() {
    local scheduled=0
    [ -e "$R/Library/LaunchDaemons/com.nixguard.isolate.plist" ] && scheduled=1
    rm -f "$R/Library/LaunchDaemons/com.nixguard.isolate.plist"
    rm -rf "$R/var/db/nixguard-isolate"
    [ "$scheduled" = 0 ] || launchctl bootout "system/$LABEL" >/dev/null 2>&1
    return 0
}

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
    if [ "${2:-}" != quiet ]; then log_msg "This Mac is no longer isolated ($1)."; emit_result success "$1"; fi
    [ -d "$STATE" ] && put phase "done"
    clean_up
}

restore_previous() { # an "isolate again" that died or failed: the rules from before it
    [ -s "$STATE/previous.pf" ] || return 0
    mv -f "$STATE/previous.pf" "$STATE/rules.pf"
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
    if [ "$(st phase)" = extending ]; then restore_previous; rm -f "$R/var/db/nixguard-isolate/loaded"; put phase isolated; fi
    put ticks $(($(st ticks) + 1))
    if [ -s "$STATE/loaded" ] && [ "$(anchor_rules)" = "$(cat "$STATE/loaded")" ] && in_place; then return 0; fi
    for _try in 1 2 3; do
        if load_rules; then log_msg "Put the isolation rules back."; return 0; fi
        sleep 2
    done
    log_msg "Error: could not put the isolation rules back."
    release isolation_lost
}

# flock(2) on file descriptor 9, which this shell keeps open: macOS has no flock command, but it has perl.
take_lock() { # <seconds>
    exec 9> "$R/var/db/nixguard-isolate.lock" || return 1
    perl -e 'open(my $f, ">&=", 9) or exit 1; for (0 .. $ARGV[0]) { flock($f, 6) and exit 0; sleep 1 if $_ < $ARGV[0] } exit 1' "$1" 2>/dev/null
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
            RAW_RUN=$(perl -MJSON::PP -e 'my $a = decode_json(<STDIN>)->{parameters}{extra_args}; for (ref $a eq "ARRAY" ? @$a : ()) { if (defined $_ && !ref $_ && /\Angr-[a-f0-9]{20}\z/) { print; last } }' <<< "$INPUT_JSON" 2>/dev/null)
            if [[ "$RAW_RUN" =~ ^ngr-[a-f0-9]{20}$ ]]; then RUN_ID="$RAW_RUN"; fi
        fi
        if command -v perl >/dev/null 2>&1 && ! take_lock 60; then
            log_msg "Error: another isolate or release is still running."; emit_result failure busy; exit 1
        fi
        trap '[ "$EMITTED" = 1 ] || emit_result failure error' EXIT
        trap 'exit 1' HUP INT TERM
        case "$(st phase)" in isolated|extending|applying|releasing) KNOWN=1 ;; *) KNOWN=0 ;; esac
        if [ "$KNOWN" = 0 ] && ! any_rules; then
            unpin_hosts; EMITTED=1
            if [ "$MODE" != if-isolated ]; then log_msg "Notice: this Mac was not isolated."; emit_result success not_isolated; fi
            clean_up; exit 0
        fi
        rm -f "$R/var/db/nixguard-isolate/failed"
        release released ;;
    tick)
        if command -v perl >/dev/null 2>&1; then take_lock 0 || exit 0; fi # an isolate or release is running
        tick ;;
    # The rest are nixguard-isolate-host.sh's own calls; it holds the lock.
    load) load_rules ;;
    rollback) release rolled_back quiet ;;
    restore-previous) restore_previous && load_rules && put phase isolated ;;
    *) echo "Usage: $0 [--local]" >&2; exit 2 ;;
esac
