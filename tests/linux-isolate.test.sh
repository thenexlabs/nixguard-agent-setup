#!/bin/bash
# Checks for linux/active-response/nixguard-isolate-host.sh and nixguard-release-host.sh with fakes: every refusal, the
# order of the steps, roll back, the name pin in /etc/hosts, the timer, damaged state and the lock. Nothing touches a
# real firewall, systemd or /etc: fakes stand in for nft, systemctl, ss, ip, getent and the connection to the manager.
# What the rules really let through is in tests/linux-isolate-netns.test.sh.
# Run: bash tests/linux-isolate.test.sh   (needs bash, jq and flock)
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
ISOLATE="$ROOT/linux/active-response/nixguard-isolate-host.sh"
RELEASE="$ROOT/linux/active-response/nixguard-release-host.sh"
FAILS=0; PASSES=0
bash -n "$ISOLATE" && bash -n "$RELEASE" || { echo "FAIL: syntax"; exit 1; }
for tool in jq flock; do command -v "$tool" >/dev/null 2>&1 || { echo "missing $tool"; exit 2; }; done

WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
BIN="$WORK/bin"; mkdir "$BIN"
cat > "$BIN/nft" <<'FAKE'
#!/bin/bash
# One table, kept in $F/table. -c only checks.
echo "nft $*" >> "$F/calls"
case "$*" in
  "-c -f "*) [ ! -e "$F/no-nft" ] ;;
  "-f "*) [ ! -e "$F/load-fails" ] && sed '1,2d' "$2" > "$F/table" ;;
  "list table inet nixguard_isolate") cat "$F/table" 2>/dev/null ;;
  "delete table inet nixguard_isolate") [ -e "$F/stuck" ] || rm "$F/table" ;;
  "list ruleset") cat "$F/table" 2>/dev/null; true ;;
  *) exit 1 ;;
esac
FAKE
cat > "$BIN/systemctl" <<'FAKE'
#!/bin/bash
echo "systemctl $*" >> "$F/calls"
case "$*" in
  "enable --now nixguard-isolate.timer") [ -e "$F/timer-fails" ] || : > "$F/timer" ;;
  "is-active --quiet nixguard-isolate.timer") [ -e "$F/timer" ] ;;
  "enable nixguard-isolate-boot.service") : > "$F/boot-unit" ;;
  "disable --now nixguard-isolate.timer") rm -f "$F/timer" ;;
  "disable nixguard-isolate-boot.service") rm -f "$F/boot-unit" ;;
esac
FAKE
cat > "$BIN/ss" <<'FAKE'
#!/bin/bash
echo "ss $*" >> "$F/calls"
[ "$1" = -tnp ] || exit 0
echo 'Recv-Q Send-Q Local Address:Port Peer Address:Port Process'
echo '0 0 10.0.0.9:22 198.51.100.66:50000 users:(("sshd",pid=5,fd=4))'
[ -s "$F/peer" ] && echo "0 0 10.0.0.9:50123 $(cat "$F/peer") users:((\"wazuh-agentd\",pid=77,fd=9))"
FAKE
cat > "$BIN/timeout" <<'FAKE'
#!/bin/bash
# The manager answers, unless the rules in place would stop it or the test says so. Anything else is run.
shift
if [ "$1" = bash ]; then
  echo "connect $5" >> "$F/calls"
  [ -e "$F/unreachable" ] && exit 1
  [ -s "$F/table" ] || exit 0
  [ -e "$F/term" ] && kill -TERM "$PPID"
  [ ! -e "$F/unreachable-isolated" ] && grep -q "daddr { .*$5.* } tcp dport" "$F/table"; exit
fi
exec "$@"
FAKE
cat > "$BIN/getent" <<'FAKE'
#!/bin/bash
# "files dns", as nsswitch.conf has it; DNS is gone once the table is there.
awk -v n="$2" '$2 == n { print $1, "STREAM", n }' "$F/root/etc/hosts" > "$F/found"
if [ -s "$F/found" ]; then cat "$F/found"; elif [ ! -s "$F/table" ] && [ -s "$F/dns" ]; then sed 's/$/ STREAM/' "$F/dns"; fi
FAKE
printf '#!/bin/bash\necho "1: lo inet 127.0.0.1/8 scope host lo"; echo "2: eth0 inet 10.0.0.9/24 brd 10.0.0.255"; echo "2: eth0 inet6 2001:db8::9/64 scope global"\n' > "$BIN/ip"
printf '#!/bin/bash\nexit 1\n' > "$BIN/iptables"; for t in iptables-restore ip6tables ip6tables-restore; do cp "$BIN/iptables" "$BIN/$t"; done
printf '#!/bin/bash\nexit 0\n' > "$BIN/sync"
chmod +x "$BIN"/*
RUN="ngr-0123456789abcdef0123"; MGR=203.0.113.10; MGR6=2001:db8:0:0:0:0:0:10

new_host() {
    N=$((${N:-0} + 1)); F="$WORK/host$N"; export F; FAKE="$F/root"; LOG="$F/log"; DB="$FAKE/var/lib/nixguard-isolate"
    mkdir -p "$FAKE/var/ossec/etc" "$FAKE/var/ossec/bin" "$FAKE/var/lib" "$FAKE/run/systemd/system" "$FAKE/etc/systemd/system" "$FAKE/proc/net"
    : > "$F/calls"; : > "$FAKE/proc/net/if_inet6"
    echo "012 web01 any 00secret00" > "$FAKE/var/ossec/etc/client.keys"
    printf '<ossec_config>\n  <client>\n    <server>\n      <!-- <address>old.example</address> -->\n      <address>%s</address>\n    </server>\n  </client>\n</ossec_config>\n' "$MGR" > "$FAKE/var/ossec/etc/ossec.conf"
    printf '127.0.0.1\tlocalhost' > "$FAKE/etc/hosts" # no newline at the end, on purpose
    echo "$MGR:1514" > "$F/peer"; cp "$FAKE/etc/hosts" "$F/hosts.before"
}
raw() { printf '%s\n' "$2" | env -i F="$F" PATH="$BIN:$PATH" NIXGUARD_ISOLATE_ROOT="$FAKE" NIXGUARD_AR_LOG="$LOG" bash "$1"; STATUS=$?; }
ar() { local s="$1"; shift; raw "$s" "$(jq -cn '{version:1,command:"add",parameters:{extra_args:$ARGS.positional,alert:{}}}' --args -- "$@")"; }
mode() { env -i F="$F" PATH="$BIN:$PATH" NIXGUARD_ISOLATE_ROOT="$FAKE" NIXGUARD_AR_LOG="$LOG" bash "$RELEASE" "$1"; STATUS=$?; }
lines() { grep -E '^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} active-response/bin/nixguard-(isolate|release)-host: \{' "$LOG" 2>/dev/null; }
result() { lines | tail -1 | sed 's/^[^{]*//' | jq -r "$1" 2>/dev/null; }
said() { result '"\(.nixguard.action) \(.nixguard.result) \(.nixguard.reason)"'; }
check() { if [ "$2" = "$3" ]; then PASSES=$((PASSES + 1)); else FAILS=$((FAILS + 1)); echo "FAIL: host$N $1: expected [$2], got [$3]"; fi; }
as_before() {
    check "$1: hosts, byte for byte" same "$(cmp -s "$FAKE/etc/hosts" "$F/hosts.before" && echo same)"
    check "$1: no table, state, unit or timer" "" "$(ls -d "$F/table" "$DB" "$FAKE/etc/systemd/system/"* "$F/timer" "$F/boot-unit" "$FAKE/run/nixguard-isolate.work" 2>/dev/null)"
}

# --- Isolate, isolate again, release ---
new_host; ar "$ISOLATE" "$MGR,2001:DB8::10" "$RUN" 60
check "result" "isolate-host success isolated" "$(said)"; check "exit" 0 "$STATUS"
check "whole line" "{\"version\":1,\"command\":\"add\",\"parameters\":{\"program\":\"nixguard-isolate-host\"},\"nixguard\":{\"action\":\"isolate-host\",\"target\":\"012\",\"run\":\"$RUN\",\"result\":\"success\",\"reason\":\"isolated\"}}" "$(lines | sed 's/^[^{]*//')"
check "three chains that drop" 3 "$(grep -c 'policy drop;' "$F/table")"
check "TCP out only to the managers" "    ip daddr { $MGR } tcp dport { 1514, 1515 } accept
    ip6 daddr { $MGR6 } tcp dport { 1514, 1515 } accept" "$(grep 'tcp dport' "$F/table")"
check "no rule looks at connection state" 0 "$(grep -cE 'ct state|established' "$F/table")"; check "DNS does not pass" 0 "$(grep -cE 'dport \{?.*\b53\b' "$F/table")"
check "the timer runs before the rules load" yes "$(awk '/enable --now/ { t = NR } /^nft -f/ { if (!r) r = NR } END { if (t && t < r) print "yes" }' "$F/calls")"
check "a new connection is made after the rules load" yes "$(awk '/^nft -f/ { r = NR } /^connect/ { c = NR } END { if (r && r < c) print "yes" }' "$F/calls")"
check "other sessions are closed, not the manager's or this host's own" 1 "$(grep -c "^ss -K .*not dst 127.0.0.0/8 .*not dst $MGR and .*not dst 10.0.0.9" "$F/calls")"
check "state folder is root's only" "drwx------" "$(ls -ld "$DB" | cut -c1-10)"; check "the key is not logged" 0 "$(grep -c 00secret00 "$LOG")"
check "the timer runs the copy outside the agent" "ExecStart=/bin/bash /var/lib/nixguard-isolate/nixguard-release-host.sh --tick" "$(grep ExecStart "$FAKE/etc/systemd/system/nixguard-isolate.service")"
check "the copy is this script" same "$(cmp -s "$RELEASE" "$DB/nixguard-release-host.sh" && echo same)"
check "again at boot, before the network" 1 "$(grep -c '^Before=network-pre.target' "$FAKE/etc/systemd/system/nixguard-isolate-boot.service")"
FIRST=$(cat "$DB/expires_at")
ar "$ISOLATE" "$MGR" "$RUN" 1440
check "again" "isolate-host success already_isolated" "$(said)"; check "extended" yes "$([ "$(cat "$DB/expires_at")" -gt "$FIRST" ] && echo yes)"
check "the new list replaces the old" 1 "$(grep -c 'tcp dport' "$F/table")"
LATER=$(cat "$DB/expires_at"); ar "$ISOLATE" "$MGR" "$RUN" 60; check "never shortened" "$LATER" "$(cat "$DB/expires_at")"
ar "$RELEASE" "$RUN"
check "release" "release-host success released" "$(said)"; check "release command" "delete $RUN 012" "$(result '"\(.command) \(.nixguard.run) \(.nixguard.target)"')"
as_before "released"; check "one line per run" 4 "$(lines | wc -l)"
ar "$RELEASE" "$MGR" "$RUN"; check "release again, run id second" "release-host success not_isolated $RUN" "$(said) $(result .nixguard.run)"; as_before "released twice"
mode --if-isolated; check "if-isolated says nothing" "5 0" "$(lines | wc -l) $STATUS"
new_host; ar "$ISOLATE" "$MGR" "$RUN"; check "no time given: 24 hours" 1440 "$(cat "$DB/minutes")"; mode --if-isolated; check "if-isolated releases" "release-host success released" "$(said)"; as_before "if-isolated"

# --- Manager by name: pinned for the time of the isolation ---
by_name() { new_host; sed -i "s/<address>$MGR/<address>soc.example.com/" "$FAKE/var/ossec/etc/ossec.conf"; }
by_name; printf '%s\n198.51.100.77\n' "$MGR" > "$F/dns"; ar "$ISOLATE" "$MGR" "$RUN" 60; check "name: isolated" "isolate-host success isolated" "$(said)"
check "name: only the allowed address is pinned, on its own line" "$MGR soc.example.com # nixguard-isolate" "$(tail -1 "$FAKE/etc/hosts")"
ar "$ISOLATE" "$MGR" "$RUN" 120; check "name: again" "isolate-host success already_isolated 1" "$(said) $(grep -c nixguard "$FAKE/etc/hosts")"
ar "$RELEASE" "$RUN"; as_before "name: released"
by_name; echo "$MGR" > "$F/dns"; ar "$ISOLATE" "$MGR" "$RUN" 60; printf '192.0.2.50 printer\n\n' >> "$FAKE/etc/hosts"; ar "$RELEASE"
check "hosts changed meanwhile: only our line goes" "$(printf '127.0.0.1\tlocalhost\n192.0.2.50 printer\n\nx')" "$(cat "$FAKE/etc/hosts"; echo x)"
by_name; echo 198.51.100.77 > "$F/dns"; ar "$ISOLATE" "$MGR" "$RUN" 60; check "name moved: the connected manager is pinned" "$MGR soc.example.com # nixguard-isolate" "$(tail -1 "$FAKE/etc/hosts")"
by_name; echo "$MGR" > "$F/dns"; rm "$FAKE/etc/hosts"; mkdir "$FAKE/etc/hosts"; ar "$ISOLATE" "$MGR" "$RUN" 60; check "hosts cannot be written" "isolate-host failure hosts_pin_failed" "$(said)"; check "and no rule was loaded" "0 " "$(grep -c '^nft -f' "$F/calls") $(ls "$DB" 2>/dev/null)"
by_name; printf '\n198.51.100.77 soc.example.com\n' >> "$FAKE/etc/hosts"; cp "$FAKE/etc/hosts" "$F/hosts.before"; ar "$ISOLATE" "$MGR" "$RUN" 60
check "hosts sends the name elsewhere" "isolate-host failure manager_name_unresolved 1" "$(said) $(lines | wc -l)"; as_before "hosts sends the name elsewhere"

# --- Refusals change nothing ---
refused() { check "$1" "isolate-host failure $1" "$(said)"; check "$1: one line, exit 1" "1 1" "$(lines | wc -l) $STATUS"; as_before "$1"; }
for bad in "" "203.0.113.10;id" '$(id)' "manager.example.com" "203.0.113.256" "0203.0.113.10" "203.0.113.10," ",203.0.113.10" "203.0.113.10,,203.0.113.11" "203.0.113.10 203.0.113.11" "0.0.0.0" "127.0.0.1" "224.0.0.1" "255.255.255.255" "::1" "::" "fe80::1" "ff02::1" "::ffff:203.0.113.10" "1:2:3" "1::2::3" "2001:db8::12345" "1:2:3:4:5:6:7:8:" "203.0.113.0/24" "1.0.0.1,1.0.0.2,1.0.0.3,1.0.0.4,1.0.0.5,1.0.0.6,1.0.0.7,1.0.0.8,$MGR"; do
    new_host; ar "$ISOLATE" "$bad" "$RUN" 60; refused invalid_allow
done
for bad in 59 10081 0 -5 60.5 abc 0100 "60;id" 99999999; do new_host; ar "$ISOLATE" "$MGR" "$RUN" "$bad"; refused invalid_expires; done
for bad in "" ngr-xyz "ngr-0123456789abcdef0123\"}" "ngr-0123"; do new_host; ar "$ISOLATE" "$MGR" "$bad" 60; refused invalid_run; check "no run id echoed" "" "$(result .nixguard.run)"; done
new_host; ar "$ISOLATE" "$MGR" "$RUN" 60 more; refused invalid_args
new_host; raw "$ISOLATE" ""; refused no_input
new_host; raw "$ISOLATE" "not json"; refused invalid_run
new_host; raw "$ISOLATE" "{\"parameters\":{\"extra_args\":[[\"$MGR\"],\"$RUN\"]}}"; refused invalid_allow
for f in wazuh-analysisd wazuh-remoted; do new_host; : > "$FAKE/var/ossec/bin/$f"; ar "$ISOLATE" "$MGR" "$RUN"; refused is_manager; done
new_host; ar "$ISOLATE" "$MGR,10.0.0.9" "$RUN"; refused is_manager
new_host; ar "$ISOLATE" "$MGR,2001:db8::9" "$RUN"; refused is_manager
new_host; rmdir "$FAKE/run/systemd/system"; ar "$ISOLATE" "$MGR" "$RUN"; refused unsupported_os
new_host; : > "$F/peer"; ar "$ISOLATE" "$MGR" "$RUN"; refused agent_not_connected
new_host; echo "$MGR:11514" > "$F/peer"; ar "$ISOLATE" "$MGR" "$RUN"; refused manager_port
new_host; echo "192.168.1.4:1514" > "$F/peer"; ar "$ISOLATE" "$MGR" "$RUN"; refused manager_mismatch
new_host; echo "[::ffff:$MGR]:1514" > "$F/peer"; ar "$ISOLATE" "$MGR" "$RUN"; check "dual-stack socket" "isolate-host success isolated" "$(said)"
new_host; sed -i "s/<address>$MGR/<address>198.51.100.4/" "$FAKE/var/ossec/etc/ossec.conf"; ar "$ISOLATE" "$MGR" "$RUN"; refused manager_mismatch
new_host; : > "$FAKE/var/ossec/etc/ossec.conf"; ar "$ISOLATE" "$MGR" "$RUN"; refused agent_config_unreadable
new_host; sed -i "s/<address>$MGR/<address>a b;id/" "$FAKE/var/ossec/etc/ossec.conf"; ar "$ISOLATE" "$MGR" "$RUN"; refused agent_config_unreadable
new_host; : > "$F/unreachable"; ar "$ISOLATE" "$MGR" "$RUN"; refused manager_unreachable; check "nothing was tried" 0 "$(grep -cE '^(nft -f|systemctl)' "$F/calls")"
new_host; : > "$F/no-nft"; ar "$ISOLATE" "$MGR" "$RUN"; refused unsupported_firewall
new_host; mkdir "$F/alone"; cp "$ISOLATE" "$F/alone/"; ar "$F/alone/nixguard-isolate-host.sh" "$MGR" "$RUN"; refused release_missing

# --- Rolled back ---
new_host; : > "$F/unreachable-isolated"; ar "$ISOLATE" "$MGR" "$RUN" 60; refused manager_unreachable
new_host; : > "$F/timer-fails"; ar "$ISOLATE" "$MGR" "$RUN" 60; refused schedule_failed; check "no rule was loaded" 0 "$(grep -c '^nft -f' "$F/calls")"
new_host; : > "$F/load-fails"; ar "$ISOLATE" "$MGR" "$RUN" 60; refused rules_failed
new_host; : > "$F/unreachable-isolated"; : > "$F/stuck"; ar "$ISOLATE" "$MGR" "$RUN" 60; check "roll back failed" "isolate-host failure rollback_failed" "$(said)"
rm "$F/stuck"; mode --tick; check "the timer finishes it" "release-host success released" "$(said)"; as_before "roll back finished by the timer"
new_host; : > "$F/term"; ar "$ISOLATE" "$MGR" "$RUN" 60; check "stopped half way" "isolate-host failure error 1" "$(said) $(lines | wc -l)"; as_before "stopped half way"
new_host; : > "$F/term"; : > "$F/stuck"; ar "$ISOLATE" "$MGR" "$RUN" 60; check "stopped half way, roll back failed" "isolate-host failure rollback_failed 1" "$(said) $(lines | wc -l)"
rm "$F/stuck"; mode --tick; check "stopped half way: the timer finishes it" "release-host success released" "$(said)"; as_before "stopped half way, finished by the timer"
new_host; ar "$ISOLATE" "$MGR" "$RUN" 60; cp "$F/table" "$F/table1"; WAS=$(cat "$DB/expires_at"); : > "$F/unreachable-isolated"
sleep 1; ar "$ISOLATE" "$MGR,$MGR6" "$RUN" 120; check "again, unreachable" "isolate-host failure manager_unreachable" "$(said)"
check "again, unreachable: old rules" "$(cat "$F/table1")" "$(cat "$F/table")"; check "again, unreachable: old end, still isolated" "$WAS isolated" "$(cat "$DB/expires_at") $(cat "$DB/phase")"
ar "$RELEASE"; as_before "released after a failed again"

# --- The timer and the boot unit ---
new_host; ar "$ISOLATE" "$MGR" "$RUN" 60; cp "$F/table" "$F/table1"; mode --tick; check "tick: nothing to say" 1 "$(lines | wc -l)"; check "tick counted" 1 "$(cat "$DB/ticks")"
rm "$F/table"; mode --tick; check "flushed: back" "$(cat "$F/table1")" "$(cat "$F/table")"
echo "    ip daddr 198.51.100.66 accept" >> "$F/table"; mode --tick; check "changed: back" "$(cat "$F/table1")" "$(cat "$F/table")"
rm "$F/table"; mode --boot; check "boot: back, not counted" "$(cat "$F/table1") 3" "$(cat "$F/table") $(cat "$DB/ticks")"
rm "$F/table"; : > "$F/load-fails"; mode --boot; check "boot, rules do not load: left to the timer" "isolated 1" "$(cat "$DB/phase") $(lines | wc -l)"
mode --tick; check "tick, rules do not load: released, and said" "release-host success isolation_lost" "$(said)"; as_before "isolation lost"
new_host; ar "$ISOLATE" "$MGR" "$RUN" 60; echo 1000 > "$DB/expires_at"; mode --boot; check "time was up while switched off" "release-host success expired" "$(said)"; check "expired: run id of the isolation" "$RUN" "$(result .nixguard.run)"; as_before "expired"
new_host; ar "$ISOLATE" "$MGR" "$RUN" 60; echo 60 > "$DB/ticks"; mode --tick; check "awake long enough, whatever the clock says" "release-host success expired" "$(said)"; as_before "expired by ticks"
for file in expires_at minutes ticks; do new_host; ar "$ISOLATE" "$MGR" "$RUN" 60; echo 'x$(id)' > "$DB/$file"; mode --tick; check "damaged $file" "release-host success state_lost" "$(said)"; as_before "damaged $file"; done
new_host; ar "$ISOLATE" "$MGR" "$RUN" 60; echo '?' > "$DB/phase"; mode --tick; check "damaged phase" "release-host success state_lost" "$(said)"; as_before "damaged phase"
for p in applying releasing; do new_host; ar "$ISOLATE" "$MGR" "$RUN" 60; echo "$p" > "$DB/phase"; mode --tick; check "died while $p" "release-host success $([ $p = applying ] && echo interrupted || echo released)" "$(said)"; as_before "died while $p"; done
new_host; ar "$ISOLATE" "$MGR" "$RUN" 60; echo applying > "$DB/phase"; ar "$ISOLATE" "$MGR" "$RUN" 60; check "isolate after one that died" "isolate-host success isolated" "$(said)"
cp "$F/table" "$F/table1"; mkdir "$DB/previous"; cp "$DB/rules.nft" "$DB/previous/"; printf 'x\nx\npolicy drop;\n' > "$DB/rules.nft"; echo extending > "$DB/phase"; mode --tick
check "died while extending: the older rules" "$(cat "$F/table1") isolated" "$(cat "$F/table") $(cat "$DB/phase")"
: > "$F/stuck"; echo 1000 > "$DB/expires_at"; mode --tick; mode --tick; check "rules stuck: reported once" "3 release-host failure rules_still_present" "$(lines | wc -l) $(said)"
rm "$F/stuck"; mode --tick; check "then released" "release-host success released" "$(said)"; as_before "stuck, then released"

# --- Release without state, without input, and while another run holds the lock ---
new_host; ar "$ISOLATE" "$MGR" "$RUN" 60; rm -rf "$F"/root/var/lib/nixguard-isolate; mode --local; check "no state: released" "release-host success released" "$(said)"; as_before "no state"
new_host; ar "$ISOLATE" "$MGR" "$RUN" 60; raw "$RELEASE" ""; check "release without input" "release-host failure no_input" "$(said)"
raw "$RELEASE" "not json"; check "release with bad input still releases" "release-host success released" "$(said)"; as_before "bad input"
new_host; (exec 9> "$FAKE/run/nixguard-isolate.lock"; flock 9; sleep 3) & sleep 0.5
START=$(date +%s); ar "$ISOLATE" "$MGR" "$RUN" 60; check "waits for the other run" "isolate-host success isolated yes" "$(said) $([ $(($(date +%s) - START)) -ge 2 ] && echo yes)"; wait
(exec 9> "$FAKE/run/nixguard-isolate.lock"; flock 9; sleep 2) & sleep 0.5; mode --tick; check "a tick does not wait" 0 "$(cat "$DB/ticks")"; wait

echo "linux isolate: $PASSES passed, $FAILS failed"
[ "$FAILS" = 0 ]
