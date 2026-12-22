#!/bin/bash
# Checks for mac/active-response/nixguard-isolate-host.sh and nixguard-release-host.sh on any machine with bash, perl
# and jq. Fakes stand in for pfctl (main ruleset, one anchor, enable tokens, states, kept in files and printed back the
# way pf does), launchctl, lsof, nc, ifconfig and dscacheutil. No real Mac or real pf has run these scripts yet.
# Run: bash tests/mac-isolate.test.sh   (with macOS's own bash version: see README.md)
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
ISOLATE="$ROOT/mac/active-response/nixguard-isolate-host.sh"
RELEASE="$ROOT/mac/active-response/nixguard-release-host.sh"
FAILS=0; PASSES=0
bash -n "$ISOLATE" && bash -n "$RELEASE" || { echo "FAIL: syntax"; exit 1; }
for tool in perl jq; do command -v "$tool" >/dev/null 2>&1 || { echo "missing $tool"; exit 2; }; done

WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
BIN="$WORK/bin"; mkdir "$BIN"
cat > "$BIN/pfctl" <<'FAKE'
#!/bin/bash
# State in $F: main (scrub and filter rules), nat, anchor, enabled, tokens, states, skip. Every call goes to calls.
echo "pfctl $*" >> "$F/calls"
op="" anchor="" dry=0 only=0 arg=""
while [ $# -gt 0 ]; do case "$1" in
  -q|-v) ;; -n) dry=1 ;; -R) only=1 ;; -a) anchor="$2"; shift ;;
  -sr) op=show; arg=rules ;; -s) op=show; arg="$2"; shift ;; -f) op=load; arg="$2"; shift ;;
  -F) op=flush; arg="$2"; shift ;; -E) op=enable ;; -X) op=disable; arg="$2"; shift ;; *) echo "bad $1" >&2; exit 1 ;;
esac; shift; done
printed() { sed -E -e 's/^(anchor "[^"]*")$/\1 all/' | grep -v '^$'; }
case "$op:$arg" in
  show:rules) if [ -n "$anchor" ]; then cat "$F/anchor" 2>/dev/null; else cat "$F/main"; fi ;;
  show:info) if [ -e "$F/enabled" ]; then echo "Status: Enabled for 0 days"; else echo "Status: Disabled"; fi ;;
  show:Interfaces) printf 'lo0 (skip)\nen0\n'; [ -e "$F/skip" ] && echo "utun3 (skip)" ;;
  show:dummynet) echo 'dummynet-anchor "com.apple/*" all' ;;
  load:*) [ "$arg" = - ] && text=$(cat) || text=$(cat "$arg")
     [ -e "$F/reject" ] && exit 1
     [ "$dry" = 1 ] && exit 0
     if [ -n "$anchor" ]; then [ "$anchor" = nixguard/isolate ] || exit 1; printed <<< "$text" > "$F/anchor"
     else [ "$only" = 1 ] || : > "$F/nat"
          [ -e "$F/main-fails" ] || printed <<< "$text" | grep -v '^dummynet' > "$F/main"; fi ;;
  flush:rules) [ -n "$anchor" ] || exit 1; [ -e "$F/stuck" ] || rm -f "$F/anchor" ;;
  flush:states) : > "$F/states" ;;
  enable:) t=$((7000 + $(wc -l < "$F/tokens"))); echo "$t" >> "$F/tokens"; : > "$F/enabled"; printf 'pf enabled\nToken : %s\n' "$t" >&2 ;;
  disable:*) grep -qx "$arg" "$F/tokens" || exit 1; grep -vx "$arg" "$F/tokens" > "$F/t2"; cat "$F/t2" > "$F/tokens"; [ -s "$F/tokens" ] || rm -f "$F/enabled" ;;
  *) exit 1 ;;
esac
FAKE
cat > "$BIN/launchctl" <<'FAKE'
#!/bin/bash
echo "launchctl $*" >> "$F/calls"
case "$1" in
  bootstrap) [ -e "$F/launchd-fails" ] || cp "$3" "$F/job" ;;
  print) [ -e "$F/job" ] ;;
  bootout) rm -f "$F/job"; [ -e "$F/pre-bootout" ] || : ;;
esac
FAKE
cat > "$BIN/lsof" <<'FAKE'
#!/bin/bash
[ -s "$F/peer" ] && printf 'p77\nf9\nn10.0.0.9:50123->%s\n' "$(cat "$F/peer")"
FAKE
cat > "$BIN/nc" <<'FAKE'
#!/bin/bash
# The manager answers, unless the rules in place would stop it or the test says so.
echo "nc $*" >> "$F/calls"
[ -e "$F/unreachable" ] && exit 1
[ -s "$F/anchor" ] && [ -e "$F/term" ] && kill -TERM "$PPID"
if [ -s "$F/anchor" ]; then [ ! -e "$F/unreachable-isolated" ] && grep -q "^pass out quick .* to $4 port" "$F/anchor"; else exit 0; fi
FAKE
cat > "$BIN/dscacheutil" <<'FAKE'
#!/bin/bash
[ "$1" = -q ] || exit 0
awk -v n="$5" '$2 == n { print (index($1, ":") ? "ipv6_address: " : "ip_address: ") $1 }' "$F/root/etc/hosts" > "$F/found"
if [ -s "$F/found" ]; then cat "$F/found"; elif [ ! -s "$F/anchor" ] && [ -s "$F/dns" ]; then sed 's/^/ip_address: /' "$F/dns"; fi
FAKE
printf '#!/bin/bash\nprintf "lo0: flags\\n\\tinet 127.0.0.1 netmask 0xff000000\\n\\tinet6 fe80::1%%%%lo0 prefixlen 64\\nen0: flags\\n\\tinet 10.0.0.9 netmask 0xffffff00\\n\\tinet6 2001:db8::9 prefixlen 64\\n"\n' > "$BIN/ifconfig"
for t in killall chown sync; do printf '#!/bin/bash\nexit 0\n' > "$BIN/$t"; done
chmod +x "$BIN"/*
RUN="ngr-0123456789abcdef0123"; MGR=203.0.113.10; MGR6=2001:db8:0:0:0:0:0:10

DEFAULT_MAIN='scrub-anchor "com.apple/*" all fragment reassemble
anchor "com.apple/*" all'
new_mac() {
    N=$((${N:-0} + 1)); F="$WORK/mac$N"; export F; FAKE="$F/root"; LOG="$F/log"; DB="$FAKE/var/db/nixguard-isolate"
    mkdir -p "$FAKE/Library/Ossec/etc" "$FAKE/Library/Ossec/bin" "$FAKE/Library/LaunchDaemons" "$FAKE/etc" "$FAKE/var/db"
    printf '%s\n' "$DEFAULT_MAIN" > "$F/main"; echo 'nat-anchor "com.apple/*" all' > "$F/nat"; : > "$F/tokens"; echo open > "$F/states"; : > "$F/calls"
    echo "012 mac01 any 00secret00" > "$FAKE/Library/Ossec/etc/client.keys"
    printf '<ossec_config>\n  <client>\n    <server>\n      <!-- <address>old.example</address> -->\n      <address>%s</address>\n    </server>\n  </client>\n</ossec_config>\n' "$MGR" > "$FAKE/Library/Ossec/etc/ossec.conf"
    printf '127.0.0.1\tlocalhost\n\n' > "$FAKE/etc/hosts"
    echo "$MGR:1514" > "$F/peer"
    cp "$FAKE/etc/hosts" "$F/hosts.before"; cp "$F/main" "$F/main.before"; cp "$F/nat" "$F/nat.before"; cp "$F/tokens" "$F/tokens.before"
}
raw() { printf '%s\n' "$2" | env -i F="$F" PATH="$BIN:$PATH" NIXGUARD_ISOLATE_ROOT="$FAKE" NIXGUARD_AR_LOG="$LOG" "$BASH" "$1"; STATUS=$?; }
ar() { local s="$1"; shift; raw "$s" "$(jq -cn '{version:1,command:"add",parameters:{extra_args:$ARGS.positional,alert:{data:{extra_args:["no"]}}}}' --args -- "$@")"; }
mode() { env -i F="$F" PATH="$BIN:$PATH" NIXGUARD_ISOLATE_ROOT="$FAKE" NIXGUARD_AR_LOG="$LOG" "$BASH" "$RELEASE" "$1"; STATUS=$?; }
lines() { grep -E '^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} active-response/bin/nixguard-(isolate|release)-host: \{' "$LOG" 2>/dev/null; }
result() { lines | tail -1 | sed 's/^[^{]*//' | jq -r "$1" 2>/dev/null; }
said() { result '"\(.nixguard.action) \(.nixguard.result) \(.nixguard.reason)"'; }
check() { if [ "$2" = "$3" ]; then PASSES=$((PASSES + 1)); else FAILS=$((FAILS + 1)); echo "FAIL: mac$N $1: expected [$2], got [$3]"; fi; }
as_before() {
    check "$1: main ruleset" "$(cat "$F/main.before")" "$(cat "$F/main")"; check "$1: nat" "$(cat "$F/nat.before")" "$(cat "$F/nat")"
    check "$1: hosts, byte for byte" same "$(cmp -s "$FAKE/etc/hosts" "$F/hosts.before" && echo same)"
    check "$1: anchor empty" "" "$(cat "$F/anchor" 2>/dev/null)"; check "$1: enable tokens" "$(cat "$F/tokens.before")" "$(cat "$F/tokens")"
    check "$1: no state, daemon or job" "" "$(ls -d "$DB" "$FAKE/Library/LaunchDaemons/"* "$F/job" 2>/dev/null)"
}

# --- Isolate, isolate again, release ---
new_mac; ar "$ISOLATE" "$MGR,2001:DB8::10" "$RUN" 60
check "result" "isolate-host success isolated" "$(said)"; check "exit" 0 "$STATUS"
check "whole line" "{\"version\":1,\"command\":\"add\",\"parameters\":{\"program\":\"nixguard-isolate-host\"},\"nixguard\":{\"action\":\"isolate-host\",\"target\":\"012\",\"run\":\"$RUN\",\"result\":\"success\",\"reason\":\"isolated\"}}" "$(lines | sed 's/^[^{]*//')"
check "main: our anchor is the first filter rule, scrub before it" 'scrub-anchor "com.apple/*" all fragment reassemble
anchor "nixguard/isolate" all
anchor "com.apple/*" all' "$(cat "$F/main")"
check "nat untouched" "$(cat "$F/nat.before")" "$(cat "$F/nat")"
check "states dropped" "" "$(cat "$F/states")"; check "pf on, one token" "1" "$(wc -l < "$F/tokens" | tr -d ' ')"
check "every rule is quick and stateless" "" "$(grep -vE '^(pass|block)( drop| return)?( in| out)? quick .*(no state( allow-opts)?|flags S/SA|all)$' "$F/anchor")"
check "no rule keeps state" 0 "$(grep -c 'keep state' "$F/anchor")"
check "ends with block" 'block drop in quick all
block return out quick all' "$(tail -2 "$F/anchor")"
check "TCP out only to the managers" "pass out quick inet proto tcp from any to $MGR port { 1514, 1515 } flags any no state
pass out quick inet6 proto tcp from any to $MGR6 port { 1514, 1515 } flags any no state" "$(grep '^pass out .*proto tcp' "$F/anchor")"
check "DNS does not pass" 0 "$(grep -cE 'port (53|domain)' "$F/anchor")"
check "state folder is root's only" "drwx------" "$(ls -ld "$DB" | cut -c1-10)"
check "the key is not logged" 0 "$(grep -c 00secret00 "$LOG")"
check "the daemon runs the copy outside the agent" 1 "$(grep -c '<string>/var/db/nixguard-isolate/nixguard-release-host.sh</string>' "$F/job")"
check "the daemon starts before any rule loads" yes "$(awk '/bootstrap/ { b = NR } /-R -f -|-a nixguard\/isolate -f [^-]/ { if (!r) r = NR } END { if (b && b < r) print "yes" }' "$F/calls")"
FIRST=$(cat "$DB/expires_at")
ar "$ISOLATE" "$MGR" "$RUN" 1440
check "again" "isolate-host success already_isolated" "$(said)"; check "extended" yes "$([ "$(cat "$DB/expires_at")" -gt "$FIRST" ] && echo yes)"
check "the new list replaces the old" 1 "$(grep -c '^pass out .*proto tcp' "$F/anchor")"; check "still one token" 1 "$(wc -l < "$F/tokens" | tr -d ' ')"
LATER=$(cat "$DB/expires_at"); ar "$ISOLATE" "$MGR" "$RUN" 60; check "never shortened" "$LATER" "$(cat "$DB/expires_at")"
ar "$RELEASE" "$RUN"
check "release" "release-host success released" "$(said)"; check "release command" "delete $RUN 012" "$(result '"\(.command) \(.nixguard.run) \(.nixguard.target)"')"
as_before "released"; check "one line per run" 4 "$(lines | wc -l | tr -d ' ')"
ar "$RELEASE" "$RUN"; check "release again" "release-host success not_isolated" "$(said)"; as_before "released twice"
mode --if-isolated; check "if-isolated says nothing" "5 0" "$(lines | wc -l | tr -d ' ') $STATUS"

# --- pf was on already, for someone else; rules added while isolated stay ---
new_mac; echo 6999 > "$F/tokens"; cp "$F/tokens" "$F/tokens.before"; : > "$F/enabled"
ar "$ISOLATE" "$MGR" "$RUN" 60; echo 'block drop quick inet from 198.51.100.5 to any' >> "$F/main"; echo 'block drop quick inet from 198.51.100.5 to any' >> "$F/main.before"
echo "192.0.2.50 printer" >> "$FAKE/etc/hosts"; echo "192.0.2.50 printer" >> "$F/hosts.before"
ar "$RELEASE" "$RUN"; as_before "released with changes meanwhile"; check "pf still on" yes "$([ -e "$F/enabled" ] && echo yes)"

# --- Manager by name: pinned for the time of the isolation ---
new_mac; sed -i.b "s/<address>$MGR/<address>soc.example.com/" "$FAKE/Library/Ossec/etc/ossec.conf"; printf '%s\n198.51.100.77\n' "$MGR" > "$F/dns"
ar "$ISOLATE" "$MGR" "$RUN" 60; check "name: isolated" "isolate-host success isolated" "$(said)"
check "name: only the allowed address is pinned" "$MGR soc.example.com # nixguard-isolate" "$(grep nixguard "$FAKE/etc/hosts")"
ar "$RELEASE" "$RUN"; as_before "name: released"
new_mac; sed -i.b "s/<address>$MGR/<address>soc.example.com/" "$FAKE/Library/Ossec/etc/ossec.conf"; echo 198.51.100.77 > "$F/dns"
ar "$ISOLATE" "$MGR" "$RUN" 60; check "name moved: the connected manager is pinned" "$MGR soc.example.com # nixguard-isolate" "$(grep nixguard "$FAKE/etc/hosts")"
ar "$RELEASE"; as_before "name moved: released"

# --- Refusals change nothing ---
refused() { check "$1" "isolate-host failure $1" "$(said)"; check "$1: one line, exit 1" "1 1" "$(lines | wc -l | tr -d ' ') $STATUS"; as_before "$1"; }
for bad in "" "203.0.113.10;id" '$(id)' "manager.example.com" "203.0.113.256" "0203.0.113.10" "203.0.113.10," ",203.0.113.10" "203.0.113.10,,203.0.113.11" "203.0.113.10 203.0.113.11" "0.0.0.0" "127.0.0.1" "224.0.0.1" "255.255.255.255" "::1" "::" "fe80::1" "ff02::1" "::ffff:203.0.113.10" "1:2:3" "1::2::3" "2001:db8::12345" "1:2:3:4:5:6:7:8:" "203.0.113.0/24" "1.0.0.1,1.0.0.2,1.0.0.3,1.0.0.4,1.0.0.5,1.0.0.6,1.0.0.7,1.0.0.8,$MGR"; do
    new_mac; ar "$ISOLATE" "$bad" "$RUN" 60; refused invalid_allow
done
for bad in 59 10081 0 -5 60.5 abc 0100 "60;id" 99999999; do new_mac; ar "$ISOLATE" "$MGR" "$RUN" "$bad"; refused invalid_expires; done
for bad in "" ngr-xyz "ngr-0123456789abcdef0123\"}" "ngr-0123"; do new_mac; ar "$ISOLATE" "$MGR" "$bad" 60; refused invalid_run; check "no run id echoed" "" "$(result .nixguard.run)"; done
new_mac; ar "$ISOLATE" "$MGR" "$RUN" 60 more; refused invalid_args
new_mac; raw "$ISOLATE" ""; refused no_input
new_mac; raw "$ISOLATE" "not json"; refused invalid_run
new_mac; ar "$ISOLATE" "$MGR"; refused invalid_run
new_mac; : > "$FAKE/Library/Ossec/bin/wazuh-analysisd"; ar "$ISOLATE" "$MGR" "$RUN"; refused is_manager
new_mac; ar "$ISOLATE" "$MGR,10.0.0.9" "$RUN"; refused is_manager
new_mac; ar "$ISOLATE" "$MGR,2001:db8::9" "$RUN"; refused is_manager
new_mac; : > "$F/peer"; ar "$ISOLATE" "$MGR" "$RUN"; refused agent_not_connected
new_mac; echo "$MGR:11514" > "$F/peer"; ar "$ISOLATE" "$MGR" "$RUN"; refused manager_port
new_mac; echo "192.168.1.4:1514" > "$F/peer"; ar "$ISOLATE" "$MGR" "$RUN"; refused manager_mismatch
new_mac; : > "$FAKE/Library/Ossec/etc/ossec.conf"; ar "$ISOLATE" "$MGR" "$RUN"; refused agent_config_unreadable
new_mac; : > "$F/unreachable"; ar "$ISOLATE" "$MGR" "$RUN"; refused manager_unreachable
new_mac; : > "$F/skip"; ar "$ISOLATE" "$MGR" "$RUN"; refused firewall_not_enforceable
new_mac; : > "$F/reject"; ar "$ISOLATE" "$MGR" "$RUN"; refused unsupported_firewall
new_mac; mkdir "$F/alone"; cp "$ISOLATE" "$F/alone/"; ar "$F/alone/nixguard-isolate-host.sh" "$MGR" "$RUN"; refused release_missing

# --- Rolled back ---
new_mac; : > "$F/unreachable-isolated"; ar "$ISOLATE" "$MGR" "$RUN" 60; refused manager_unreachable
new_mac; : > "$F/term"; ar "$ISOLATE" "$MGR" "$RUN" 60; check "stopped half way" "isolate-host failure error 1" "$(said) $(lines | wc -l | tr -d ' ')"; as_before "stopped half way"
new_mac; : > "$F/term"; : > "$F/stuck"; ar "$ISOLATE" "$MGR" "$RUN" 60; check "stopped half way, roll back failed" "isolate-host failure rollback_failed 1" "$(said) $(lines | wc -l | tr -d ' ')"
rm "$F/stuck"; mode --tick; check "stopped half way: the daemon finishes it" "release-host success released" "$(said)"; as_before "stopped half way, finished by the daemon"
new_mac; : > "$F/launchd-fails"; ar "$ISOLATE" "$MGR" "$RUN" 60; refused schedule_failed; check "no rule was loaded" 0 "$(grep -cE -- '-R -f -' "$F/calls")"
new_mac; : > "$F/main-fails"; ar "$ISOLATE" "$MGR" "$RUN" 60; refused rules_failed
# A failed "isolate again" keeps the first isolation, with its rules and its end.
new_mac; ar "$ISOLATE" "$MGR" "$RUN" 60; cp "$F/anchor" "$F/anchor1"; WAS=$(cat "$DB/expires_at"); : > "$F/unreachable-isolated"
sleep 1; ar "$ISOLATE" "$MGR,$MGR6" "$RUN" 120; check "again, unreachable" "isolate-host failure manager_unreachable" "$(said)"
check "again, unreachable: old rules" "$(cat "$F/anchor1")" "$(cat "$F/anchor")"; check "again, unreachable: old end, still isolated" "$WAS isolated" "$(cat "$DB/expires_at") $(cat "$DB/phase")"
ar "$RELEASE"; as_before "released after a failed again"

# --- The tick ---
new_mac; ar "$ISOLATE" "$MGR" "$RUN" 60; mode --tick; check "tick: nothing to say" 1 "$(lines | wc -l | tr -d ' ')"; check "tick counted" 1 "$(cat "$DB/ticks")"
printf '%s\n' "$DEFAULT_MAIN" > "$F/main"; rm -f "$F/anchor" "$F/enabled"; : > "$F/tokens"; mode --tick # a reboot: pf is off and empty
check "tick after a reboot: isolated again" 'anchor "nixguard/isolate" all' "$(sed -n 2p "$F/main")"; check "tick after a reboot: rules, pf on" "yes 1" "$([ -s "$F/anchor" ] && [ -e "$F/enabled" ] && echo yes) $(wc -l < "$F/tokens" | tr -d ' ')"
{ echo 'pass quick all'; cat "$F/main"; } > "$F/m2"; cp "$F/m2" "$F/main"; mode --tick; check "tick: our anchor goes first again" 'anchor "nixguard/isolate" all' "$(grep -v ^scrub "$F/main" | head -1)"
printf '%s\npass quick all\n' "$(sed -n 1p "$F/main.before")" > "$F/m3"; sed -n 2p "$F/main.before" >> "$F/m3"; cp "$F/m3" "$F/main.before"
echo 1000 > "$DB/expires_at"; mode --tick; check "time is up" "release-host success expired" "$(said)"; check "expired: run id of the isolation" "$RUN" "$(result .nixguard.run)"; as_before "expired"
new_mac; ar "$ISOLATE" "$MGR" "$RUN" 60; echo 60 > "$DB/ticks"; mode --tick; check "awake long enough, whatever the clock says" "release-host success expired" "$(said)"; as_before "expired by ticks"
for file in expires_at minutes ticks; do new_mac; ar "$ISOLATE" "$MGR" "$RUN" 60; echo 'x$(id)' > "$DB/$file"; mode --tick; check "damaged $file" "release-host success state_lost" "$(said)"; as_before "damaged $file"; done
new_mac; ar "$ISOLATE" "$MGR" "$RUN" 60; echo '?' > "$DB/phase"; mode --tick; check "damaged phase" "release-host success state_lost" "$(said)"; as_before "damaged phase"
for p in applying releasing; do new_mac; ar "$ISOLATE" "$MGR" "$RUN" 60; echo "$p" > "$DB/phase"; mode --tick; check "died while $p" "release-host success $([ $p = applying ] && echo interrupted || echo released)" "$(said)"; as_before "died while $p"; done
new_mac; ar "$ISOLATE" "$MGR" "$RUN" 60; cp "$F/anchor" "$F/anchor1"; cp "$DB/rules.pf" "$DB/previous.pf"; echo "block drop in quick all" > "$DB/rules.pf"; echo extending > "$DB/phase"; mode --tick
check "died while extending: the older rules" "$(cat "$F/anchor1") isolated" "$(cat "$F/anchor") $(cat "$DB/phase")"
: > "$F/stuck"; echo 1000 > "$DB/expires_at"; mode --tick; mode --tick; check "rules stuck: reported once" "2 release-host failure rules_still_present" "$(lines | wc -l | tr -d ' ') $(said)"
rm -f "$F/stuck"; mode --tick; check "then released" "release-host success released" "$(said)"; as_before "stuck, then released"

# --- Release without state, without input, and while another run holds the lock ---
new_mac; ar "$ISOLATE" "$MGR" "$RUN" 60; rm -rf "$F"/root/var/db/nixguard-isolate; cp "$F/tokens" "$F/tokens.before"
mode --local; check "no state: released" "release-host success released" "$(said)"; as_before "no state (pf stays on: its token is lost)"
new_mac; ar "$ISOLATE" "$MGR" "$RUN" 60; raw "$RELEASE" ""; check "release without input" "release-host failure no_input" "$(said)"
raw "$RELEASE" "not json"; check "release with bad input still releases" "release-host success released" "$(said)"; as_before "bad input"
new_mac; (exec 9> "$FAKE/var/db/nixguard-isolate.lock"; perl -e 'open(my $f, ">&=", 9); flock($f, 2)'; sleep 3) & sleep 0.5
START=$(date +%s); ar "$ISOLATE" "$MGR" "$RUN" 60; check "waits for the other run" "isolate-host success isolated yes" "$(said) $([ $(($(date +%s) - START)) -ge 2 ] && echo yes)"; wait
(exec 9> "$FAKE/var/db/nixguard-isolate.lock"; perl -e 'open(my $f, ">&=", 9); flock($f, 2)'; sleep 2) & sleep 0.5; mode --tick; check "a tick does not wait" 0 "$(cat "$DB/ticks")"; wait

echo "mac isolate (bash $BASH_VERSION): $PASSES passed, $FAILS failed"
[ "$FAILS" = 0 ]
