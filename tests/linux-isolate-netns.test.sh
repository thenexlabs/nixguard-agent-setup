#!/bin/bash
# Real-firewall checks for linux/active-response/nixguard-isolate-host.sh and nixguard-release-host.sh, in throwaway
# network namespaces: a host, its manager, another machine and a container behind the host, with real nftables,
# iptables-nft and iptables-legacy rules and real TCP and UDP traffic. This machine's own firewall is never touched.
# Only systemctl is a stub, and /var/lib, /etc, /run and /var/ossec are a temporary folder.
# Run: sudo bash tests/linux-isolate-netns.test.sh   (needs root, ip, ss, nft, iptables, python3, jq and flock)
# Exits 0 with "SKIPPED" where network namespaces are not available.
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
ISOLATE="$ROOT/linux/active-response/nixguard-isolate-host.sh"
RELEASE="$ROOT/linux/active-response/nixguard-release-host.sh"
FAILS=0; PASSES=0
skip() { echo "SKIPPED: linux-isolate-netns: $1"; exit 0; }

[ "$(id -u)" = 0 ] || skip "needs root (sudo bash $0)"
for tool in ip ss nft python3 jq flock; do command -v "$tool" >/dev/null 2>&1 || skip "$tool is not installed"; done
P="ngi$$"
ip netns add "$P-h" 2>/dev/null || skip "network namespaces are not available here"
WORK=$(mktemp -d /tmp/nixguard-netns.XXXXXX)
PIDS=()
finish() {
    local n
    [ "${#PIDS[@]}" -gt 0 ] && kill "${PIDS[@]}" 2>/dev/null
    for n in h m o c sw; do ip netns del "$P-$n" 2>/dev/null; done
    rm -rf /tmp/nixguard-netns."${WORK##*.}"
}
trap finish EXIT
ip netns exec "$P-h" nft list ruleset >/dev/null 2>&1 || skip "nftables does not work in a network namespace here"

for n in m o c sw; do ip netns add "$P-$n"; done
H() { ip netns exec "$P-h" "$@"; }
IPV6=0; [ -e /proc/net/if_inet6 ] && IPV6=1
[ "$IPV6" = 1 ] || echo "NOTE: this kernel has no IPv6: the IPv6 checks are skipped."
ip -n "$P-sw" link add br0 type bridge && ip -n "$P-sw" link set br0 up || skip "cannot create a bridge"
i=1
for n in m h o; do
    ip link add "veth0" netns "$P-$n" type veth peer name "to-$n" netns "$P-sw"
    ip -n "$P-sw" link set "to-$n" master br0 up
    ip -n "$P-$n" link set lo up; ip -n "$P-$n" link set veth0 up
    ip -n "$P-$n" addr add "10.77.0.$i/24" broadcast + dev veth0
    [ "$IPV6" = 1 ] && ip -n "$P-$n" addr add "2001:db8:77::$i/64" dev veth0 nodad
    i=$((i + 1))
done
ip link add veth0 netns "$P-c" type veth peer name docker0 netns "$P-h"
ip -n "$P-c" link set lo up; ip -n "$P-c" link set veth0 up; ip -n "$P-c" addr add 172.30.0.2/24 dev veth0
ip -n "$P-h" link set docker0 up; ip -n "$P-h" addr add 172.30.0.1/24 dev docker0
ip -n "$P-c" route add default via 172.30.0.1
H sysctl -qw net.ipv4.ip_forward=1
MGR=10.77.0.1; HOST=10.77.0.2; OTHER=10.77.0.3; MGR6=2001:db8:77::1; HOST6=2001:db8:77::2; OTHER6=2001:db8:77::3

cat > "$WORK/net.py" <<'PY'
import os, socket, sys, threading, time
mode = sys.argv[1]
def family(ip): return socket.AF_INET6 if ":" in ip else socket.AF_INET
if mode == "serve":  # serve <ipv6 0|1> <udp log> <tcp ports> <udp ports>: echo
    def echo(c):
        try:
            while True:
                d = c.recv(100)
                if not d: break
                c.sendall(d)
        except OSError: pass
    def accept(s):
        while True: threading.Thread(target=echo, args=(s.accept()[0],), daemon=True).start()
    def udp(s, port):
        while True:
            d, a = s.recvfrom(1000)
            with open(sys.argv[3], "a") as f: f.write("%s %s\n" % (port, d.decode()))
            try: s.sendto(b"reply", a)
            except OSError: pass
    for fam in [socket.AF_INET] + ([socket.AF_INET6] if sys.argv[2] == "1" else []):
        for kind, ports in ((socket.SOCK_STREAM, sys.argv[4]), (socket.SOCK_DGRAM, sys.argv[5])):
            for port in [int(p) for p in ports.split(",") if p != "-"]:
                s = socket.socket(fam, kind); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if fam == socket.AF_INET6: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                s.bind(("", port))
                if kind == socket.SOCK_STREAM: s.listen(50); threading.Thread(target=accept, args=(s,), daemon=True).start()
                else: threading.Thread(target=udp, args=(s, port), daemon=True).start()
    print("up", flush=True)
    while True: time.sleep(60)
elif mode == "probe":  # probe <ip> <port>
    s = socket.socket(family(sys.argv[2])); s.settimeout(1)
    try: s.connect((sys.argv[2], int(sys.argv[3]))); s.sendall(b"x"); print("open" if s.recv(1) == b"x" else "closed")
    except OSError: print("closed")
elif mode == "udp":  # udp <ip> <port> <text> <source port, 0 any>
    s = socket.socket(family(sys.argv[2]), socket.SOCK_DGRAM); s.settimeout(1); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.bind(("", int(sys.argv[5])))
    if sys.argv[2] == "255.255.255.255": s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"veth0")
    try: s.sendto(sys.argv[4].encode(), (sys.argv[2], int(sys.argv[3]))); print(s.recv(99).decode())
    except OSError: print("nothing")
else:  # session <ip> <port> <file> <process name>: an open connection that counts its echoes
    with open("/proc/self/comm", "w") as f: f.write(sys.argv[5])
    while True:
        try:
            s = socket.create_connection((sys.argv[2], int(sys.argv[3])), 3); s.settimeout(3); n = 0
            while True:
                s.sendall(b"x"); s.recv(1); n += 1
                with open(sys.argv[4], "w") as f: f.write(str(n))
                time.sleep(0.1)
        except OSError:
            if sys.argv[5] != "wazuh-agentd": break
            time.sleep(0.2)
PY
serve() { ip netns exec "$P-$1" python3 "$WORK/net.py" serve "$IPV6" "$WORK/udp-$1" "$2" "$3" > "$WORK/up-$1" & PIDS+=($!); }
touch "$WORK/udp-o"
serve m 22,1514,1515 -; serve o 80,1514 53,67; serve h 8080 -
for n in m o h; do for _ in $(seq 50); do grep -q up "$WORK/up-$n" && break; sleep 0.1; done; done
probe() { ip netns exec "$P-$1" python3 "$WORK/net.py" probe "$2" "$3"; }
udp() { ip netns exec "$P-$1" python3 "$WORK/net.py" udp "$2" "$3" "$4" "$5"; }
session() { rm -f "$WORK/$5"; ip netns exec "$P-$1" python3 "$WORK/net.py" session "$2" "$3" "$WORK/$5" "$4" & LAST=$!; PIDS+=("$LAST"); for _ in $(seq 50); do [ -s "$WORK/$5" ] && break; sleep 0.1; done; }
moving() { local a b; a=$(cat "$WORK/$1" 2>/dev/null); for _ in 1 2 3 4; do sleep 0.6; b=$(cat "$WORK/$1" 2>/dev/null); if [ -n "$b" ] && [ "$a" != "$b" ]; then echo alive; return; fi; done; echo dead; }

check() { if [ "$2" = "$3" ]; then PASSES=$((PASSES + 1)); else FAILS=$((FAILS + 1)); echo "FAIL: [$CASE] $1: expected [$2], got [$3]"; fi; }
same() { dump > "$WORK/after"; if diff "$WORK/before" "$WORK/after" > "$WORK/diff"; then PASSES=$((PASSES + 1)); else FAILS=$((FAILS + 1)); echo "FAIL: [$CASE] $1:"; cat "$WORK/diff"; fi; }
RUN="ngr-0123456789abcdef0123"; CASE=""

# rm keeps any wrapper this machine has in front of it (a wrapper finds the next rm on PATH).
mkdir "$WORK/rm"; ln -s "$(type -aP rm | tail -1)" "$WORK/rm/rm"; RM_PATH="$WORK/rm"
[ "$(type -P rm)" -ef "$WORK/rm/rm" ] || RM_PATH="$(dirname "$(type -P rm)"):$RM_PATH"

# Every case gets a fresh root folder and a PATH with links to the real tools: "nft" decides whether nft is there.
new_case() { # <name> <nft|no-nft> <nft|legacy: which iptables>
    local t multi
    CASE="$1"; FAKE="$WORK/root.$PASSES"; BIN="$FAKE/bin"; LOG="$FAKE/log"
    mkdir -p "$BIN" "$FAKE/var/lib" "$FAKE/var/ossec/etc" "$FAKE/var/ossec/logs" "$FAKE/etc/systemd/system" "$FAKE/run/systemd/system"
    ln -s /proc "$FAKE/proc"
    for t in bash jq ip ss flock timeout getent awk sed grep cmp date cat head tail mkdir mv cp chmod sort wc dirname sync sleep tr; do ln -s "$(type -P $t)" "$BIN/$t"; done
    [ "$2" = nft ] && ln -s "$(type -P nft)" "$BIN/nft"
    multi=$(type -P "xtables-$3-multi") || return 1
    for t in iptables ip6tables; do for s in "" -save -restore; do ln -s "$multi" "$BIN/$t$s"; done; done
    printf '#!/bin/bash\necho "$*" >> "%s/systemctl"\n' "$FAKE" > "$BIN/systemctl"; chmod +x "$BIN/systemctl"
    echo "007 web01 any 00secret00" > "$FAKE/var/ossec/etc/client.keys"
    echo "<ossec_config><client><server><address>$MGR</address></server></client></ossec_config>" > "$FAKE/var/ossec/etc/ossec.conf"
    printf '127.0.0.1 localhost' > "$FAKE/etc/hosts" # no newline at the end, on purpose
}
ar() { # <script> <json args...>
    local s="$1" a; shift
    a=$(jq -cn '$ARGS.positional' --args -- "$@")
    echo "{\"version\":1,\"command\":\"add\",\"parameters\":{\"extra_args\":$a}}" | H env -i PATH="$BIN:$RM_PATH" NIXGUARD_ISOLATE_ROOT="$FAKE" NIXGUARD_AR_LOG="$LOG" bash "$s"
}
mode() { H env -i PATH="$BIN:$RM_PATH" NIXGUARD_ISOLATE_ROOT="$FAKE" NIXGUARD_AR_LOG="$LOG" bash "$RELEASE" "$1"; }
result() { grep -E 'active-response/bin/nixguard-(isolate|release)-host: \{' "$LOG" 2>/dev/null | tail -1 | sed 's/^[^{]*//' | jq -r ".nixguard.$1"; }
results() { grep -cE 'active-response/bin/nixguard-(isolate|release)-host: \{' "$LOG" 2>/dev/null; }
dump() { # every rule on the host, without packet counters
    { H nft list ruleset 2>/dev/null; for t in iptables-legacy ip6tables-legacy; do command -v $t-save >/dev/null && H $t-save 2>/dev/null; done; } \
        | sed -E -e '/^#/d' -e 's/\[[0-9]+:[0-9]+\]/[0:0]/' -e 's/counter packets [0-9]+ bytes [0-9]+/counter/'
}
# Touch the legacy tables once, so that they are listed (empty) from the start.
for t in iptables-legacy ip6tables-legacy; do for table in filter nat; do H $t -t $table -S >/dev/null 2>&1; done; done
flush_host() {
    H nft flush ruleset
    for t in iptables-legacy ip6tables-legacy; do
        for table in filter nat; do H $t -t $table -F 2>/dev/null; H $t -t $table -X 2>/dev/null; done
    done
}
user_rules() { # <iptables command>: a host's own rules, Docker's way, plus an nftables table of its own
    local ipt="$1" v
    H nft -f - <<'NFT'
table inet customer {
  set trusted { type ipv4_addr; elements = { 192.0.2.1, 192.0.2.7 }; }
  chain input {
    type filter hook input priority 10; policy accept;
    ip saddr @trusted tcp dport 22 accept comment "office"
  }
}
NFT
    # iptables-nft creates a built-in chain (empty, policy accept) at its first use and nothing takes it away again, so a
    # host that never used ip6tables-nft has three empty ones after a release. -P makes them here from the start.
    H "$ipt" -P OUTPUT ACCEPT; H "$ipt" -P FORWARD ACCEPT; H "$ipt" -P INPUT ACCEPT
    if [ "$IPV6" = 1 ]; then for v in OUTPUT FORWARD INPUT; do H "${ipt/iptables/ip6tables}" -P "$v" ACCEPT; done; fi
    H "$ipt" -N DOCKER; H "$ipt" -N DOCKER-USER; H "$ipt" -A DOCKER-USER -j RETURN
    H "$ipt" -A FORWARD -j DOCKER-USER; H "$ipt" -A FORWARD -o docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    H "$ipt" -A FORWARD -i docker0 ! -o docker0 -j ACCEPT; H "$ipt" -A FORWARD -o docker0 -j DOCKER
    H "$ipt" -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT; H "$ipt" -A INPUT -p tcp --dport 8080 -j ACCEPT
    H "$ipt" -A INPUT -s 203.0.113.7 -m comment --comment nixguard-block -j DROP
    H "$ipt" -t nat -A POSTROUTING -s 172.30.0.0/24 ! -o docker0 -j MASQUERADE
}
agent() { [ -n "${AGENT_PID:-}" ] && kill "$AGENT_PID" 2>/dev/null; session h "$1" 1514 wazuh-agentd agent; AGENT_PID=$LAST; }

whole_run() { # <name> <nft|no-nft> <nft|legacy> <backend file>: isolate, look at everything, release, compare
    local v; new_case "$1" "$2" "$3" || { echo "NOTE: no xtables-$3-multi here: [$1] skipped."; return; }
    flush_host; user_rules "iptables-$3"; agent "$MGR"
    dump > "$WORK/before"
    check "before: manager" open "$(probe h $MGR 1514)"; check "before: other out" open "$(probe h $OTHER 80)"
    check "before: other in" open "$(probe o $HOST 8080)"; check "before: container out" open "$(probe c $OTHER 80)"
    session h "$OTHER" 80 attacker out; session o "$HOST" 8080 attacker in; session c "$OTHER" 80 attacker container
    check "before: session out" alive "$(moving out)"; check "before: session in" alive "$(moving in)"; check "before: container session" alive "$(moving container)"
    if [ "$IPV6" = 1 ]; then
        check "before: other out, IPv6" open "$(probe h $OTHER6 80)"; check "before: other in, IPv6" open "$(probe o $HOST6 8080)"
        session h "$OTHER6" 80 attacker out6; check "before: session out, IPv6" alive "$(moving out6)"
    fi

    ar "$ISOLATE" "$MGR,$MGR6,$OTHER" "$RUN" 60 # the other machine is "allowed" here, to see the ports hold too
    check "isolated" isolated "$(result reason)"; check "target" 007 "$(result target)"
    check "backend" yes "$([ -s "$FAKE/var/lib/nixguard-isolate/$4" ] && echo yes)"
    check "an allowed address: only its manager ports" "open closed" "$(probe h $OTHER 1514) $(probe h $OTHER 80)"
    ar "$ISOLATE" "$MGR,$MGR6" "$RUN" 60
    check "isolated again" already_isolated "$(result reason)"

    check "manager 1514" open "$(probe h $MGR 1514)"; check "manager 1515" open "$(probe h $MGR 1515)"
    check "manager, another port" closed "$(probe h $MGR 22)"
    check "the agent's own session" alive "$(moving agent)"
    check "new connection from the manager" closed "$(probe m $HOST 8080)"
    check "other out, port 80" closed "$(probe h $OTHER 80)"; check "other out, port 1514" closed "$(probe h $OTHER 1514)"
    check "other in" closed "$(probe o $HOST 8080)"; check "container out" closed "$(probe c $OTHER 80)"
    check "container to the host" closed "$(probe c 172.30.0.1 8080)"
    check "session out is cut" dead "$(moving out)"; check "session in is cut" dead "$(moving in)"; check "container session is cut" dead "$(moving container)"
    check "no other session left on the host" 0 "$(H ss -Htn state established "dst $OTHER" | wc -l)"
    check "loopback" open "$(probe h 127.0.0.1 8080)"; check "own address" open "$(probe h $HOST 8080)"
    v=$(udp h "$OTHER" 53 "secret-$1" 0); check "DNS does not leave" "nothing 0" "$v $(grep -c "53 secret-$1" "$WORK/udp-o" 2>/dev/null)"
    check "DHCP renewal" reply "$(udp h "$OTHER" 67 "renew-$1" 68)"
    udp h 255.255.255.255 67 "rebind-$1" 68 >/dev/null; check "DHCP rebind (broadcast) arrives" 1 "$(grep -c "67 rebind-$1" "$WORK/udp-o")"
    if [ "$IPV6" = 1 ]; then
        ip -n "$P-h" neigh flush dev veth0; ip -n "$P-m" neigh flush dev veth0
        check "manager over IPv6, neighbours unknown" open "$(probe h $MGR6 1514)"
        check "loopback, IPv6" open "$(probe h ::1 8080)"
        check "other out, IPv6" closed "$(probe h $OTHER6 80)"; check "other in, IPv6" closed "$(probe o $HOST6 8080)"
        check "new connection from the manager, IPv6" closed "$(probe m $HOST6 8080)"
        check "session out is cut, IPv6" dead "$(moving out6)"
        v=$(udp h "$OTHER6" 53 "six-$1" 0); check "DNS does not leave, IPv6" "nothing 0" "$v $(grep -c "53 six-$1" "$WORK/udp-o")"
    fi

    # Something flushes the firewall: the next tick puts the rules back, and only ours.
    if [ "$4" = rules.nft ]; then H nft delete table inet nixguard_isolate
    else H "iptables-$3" -D INPUT -j NIXGUARD-ISOLATE; H "iptables-$3" -I OUTPUT 1 -p tcp --dport 80 -j ACCEPT; fi
    check "flushed: other out works" open "$(probe h $OTHER 80)"
    mode --tick
    check "after the tick: other out" closed "$(probe h $OTHER 80)"; check "after the tick: other in" closed "$(probe o $HOST 8080)"
    check "after the tick: manager" open "$(probe h $MGR 1514)"
    [ "$4" = rules.nft ] || H "iptables-$3" -D OUTPUT -p tcp --dport 80 -j ACCEPT

    # A reboot: every rule is gone; the host's own come back first, then the boot unit runs.
    flush_host; user_rules "iptables-$3"; mode --boot
    check "after a reboot: other out" closed "$(probe h $OTHER 80)"; check "after a reboot: manager" open "$(probe h $MGR 1514)"
    check "nothing reported by ticks and boot" 2 "$(results)"

    ar "$RELEASE" "$RUN"
    check "released" "released success $RUN" "$(result reason) $(result result) $(result run)"
    same "every rule as before"
    check "after: other out" open "$(probe h $OTHER 80)"; check "after: other in" open "$(probe o $HOST 8080)"; check "after: container" open "$(probe c $OTHER 80)"
    check "after: a cut session stays closed" dead "$(moving out)"
    [ "$IPV6" = 1 ] && check "after: other out, IPv6" open "$(probe h $OTHER6 80)"
    check "state gone" no "$([ -e "$FAKE/var/lib/nixguard-isolate" ] && echo yes || echo no)"
    ar "$RELEASE" "$RUN"
    check "released twice" "not_isolated success" "$(result reason) $(result result)"; same "still as before"
}
whole_run "nftables" nft nft rules.nft
whole_run "nftables with legacy iptables" nft legacy rules.nft
whole_run "iptables-nft" no-nft nft rules.v4
whole_run "iptables-legacy" no-nft legacy rules.v4

# The manager behind a redirect: the agent sees 10.99.0.1, the packets go to 10.77.0.1. The rules let neither the real
# address nor any other redirect through, so the manager does not answer and everything is taken back.
rolled_back() { # <name> <nft|no-nft> <nft|legacy>
    new_case "$1" "$2" "$3" || return
    flush_host; user_rules "iptables-$3"
    ip -n "$P-h" route replace 10.99.0.0/24 dev veth0
    H "iptables-$3" -t nat -A OUTPUT -d 10.99.0.1 -j DNAT --to-destination "$MGR"
    echo "<client><server><address>10.99.0.1</address></server></client>" > "$FAKE/var/ossec/etc/ossec.conf"
    agent 10.99.0.1; dump > "$WORK/before"
    ar "$ISOLATE" 10.99.0.1 "$RUN" 60
    check "rolled back" "manager_unreachable failure 1" "$(result reason) $(result result) $(results)"
    same "every rule as before"; check "other out" open "$(probe h $OTHER 80)"
    check "state gone" no "$([ -e "$FAKE/var/lib/nixguard-isolate" ] && echo yes || echo no)"
}
rolled_back "roll back, nftables" nft nft
rolled_back "roll back, iptables-legacy" no-nft legacy

# Lost state, and the end of the time.
for kind in "nft nft rules.nft" "no-nft nft rules.v4" "no-nft legacy rules.v4"; do
    read -r a b _ <<< "$kind"
    new_case "lost state, $a $b" "$a" "$b" || continue
    flush_host; user_rules "iptables-$b"; agent "$MGR"; dump > "$WORK/before"
    ar "$ISOLATE" "$MGR" "$RUN"; check "isolated" isolated "$(result reason)"
    rm -rf "$FAKE"/var/lib/nixguard-isolate
    ar "$RELEASE" "$RUN"; check "released without state" released "$(result reason)"; same "every rule as before"
    ar "$ISOLATE" "$MGR" "$RUN"; check "isolated" isolated "$(result reason)"
    echo garbage > "$FAKE/var/lib/nixguard-isolate/expires_at"
    mode --tick; check "damaged state releases" state_lost "$(result reason)"; same "every rule as before"
    ar "$ISOLATE" "$MGR" "$RUN"; echo 1000 > "$FAKE/var/lib/nixguard-isolate/expires_at"
    mode --tick; check "time is up" "expired success $RUN" "$(result reason) $(result result) $(result run)"; same "every rule as before"
done

# An agent that reaches its manager over IPv6 only.
if [ "$IPV6" = 1 ]; then
    for kind in "nft nft" "no-nft nft" "no-nft legacy"; do
        read -r a b <<< "$kind"
        new_case "IPv6 manager, $a $b" "$a" "$b" || continue
        flush_host; user_rules "iptables-$b"; dump > "$WORK/before"
        echo "<client><server><address>$MGR6</address></server></client>" > "$FAKE/var/ossec/etc/ossec.conf"
        agent "$MGR6"
        ar "$ISOLATE" "$MGR6" "$RUN"; check "isolated" isolated "$(result reason)"
        check "agent session" alive "$(moving agent)"; check "manager over IPv4 is not allowed" closed "$(probe h $MGR 1514)"
        check "other, IPv6" closed "$(probe h $OTHER6 80)"
        ar "$RELEASE"; check "released" released "$(result reason)"; same "every rule as before"
    done
fi

echo "linux isolate (network namespaces, IPv6 $([ "$IPV6" = 1 ] && echo on || echo off)): $PASSES passed, $FAILS failed"
[ "$FAILS" = 0 ]
