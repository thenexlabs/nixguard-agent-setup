#!/bin/bash
# What must never strand a computer: it restarts while isolated, and its manager is gone for good. A real Wazuh manager
# and a real agent in containers; the agent's one runs systemd, so "docker restart" is a real boot of everything above
# the kernel (all processes end, the firewall is empty again, systemd starts the machine). Needs Docker and root in it.
# Run: bash tests/real/linux-restart.sh     About 5 minutes. Nothing on this computer or in NixGuard is touched.
set -u
cd "$(dirname "$0")/../.." || exit 1
NET=nixguard-restart-test; M=ngt-manager; A=ngt-agent; O=ngt-outside
VERSION="${MANAGER_VERSION:-4.9.2}"; AGENT_VERSION="${AGENT_VERSION:-4.9.1}"
FAILS=0; PASSES=0
STATE=/var/lib/nixguard-isolate
BUILD=$(mktemp -d)
clean() { docker rm -f $M $A $O >/dev/null 2>&1; docker network rm $NET >/dev/null 2>&1; rm -rf "$BUILD"; }
trap clean EXIT
docker rm -f $M $A $O >/dev/null 2>&1; docker network rm $NET >/dev/null 2>&1

check() { if [ "$2" = "$3" ]; then PASSES=$((PASSES + 1)); echo "$(date +%T) PASS $1"; else FAILS=$((FAILS + 1)); echo "$(date +%T) FAIL $1: expected [$2], got [$3]"; fi; }
within() { # <seconds> <command...>: prints the seconds it took, or "never"
    local start=$SECONDS limit=$1; shift
    while [ $((SECONDS - start)) -le "$limit" ]; do if "$@" >/dev/null 2>&1; then echo $((SECONDS - start)); return; fi; sleep 1; done; echo never
}
manager() { docker exec $M bash /manager.sh "$@"; }
opens() { docker exec $A timeout 3 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; } # can the machine open this connection?
yes_no() { if "$@" >/dev/null 2>&1; then echo yes; else echo no; fi; }
agent_line() { docker exec $A ss -Htn state established dport = :1514 | grep -q 1514; }
active() { manager agent ci-linux | grep -q ' active$'; }
alert() { manager alerts "$1" | grep -qx "$2"; }
new_run() { echo "ngr-$(od -An -N10 -tx1 /dev/urandom | tr -d ' \n')"; }

# Packages come through the proxy of the computer that runs this, where it has one.
PROXY=(); CA="${NODE_EXTRA_CA_CERTS:-${SSL_CERT_FILE:-}}"
[ -z "${HTTPS_PROXY:-}" ] || PROXY=(--build-arg "HTTPS_PROXY=$HTTPS_PROXY" --network host)
[ -n "$CA" ] && cp "$CA" "$BUILD/ca.crt" || : > "$BUILD/ca.crt"
cp tests/real/manager.sh manager/nixguard_ar_rules.xml linux/active-response/nixguard-isolate-host.sh linux/active-response/nixguard-release-host.sh "$BUILD/"
cat > "$BUILD/Dockerfile" <<'DOCKER'
FROM ubuntu:24.04 AS base
COPY ca.crt /usr/local/share/ca-certificates/test.crt
ENV DEBIAN_FRONTEND=noninteractive
RUN cat /usr/local/share/ca-certificates/test.crt >> /tmp/extra.crt; apt-get update -qq && apt-get install -y -qq ca-certificates curl python3 lsb-release adduser >/dev/null; if [ -s /tmp/extra.crt ]; then cat /tmp/extra.crt >> /etc/ssl/certs/ca-certificates.crt; fi
FROM base AS manager
ARG VERSION
COPY manager.sh nixguard_ar_rules.xml /
RUN bash /manager.sh install $VERSION /nixguard_ar_rules.xml
CMD ["bash", "-c", "rm -f /var/ossec/var/run/*.pid; /var/ossec/bin/wazuh-control start; exec sleep infinity"]
FROM base AS agent
ARG AGENT_VERSION
RUN apt-get install -y -qq systemd systemd-sysv dbus nftables iproute2 jq kmod >/dev/null && curl -fsS -o /tmp/agent.deb https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_${AGENT_VERSION}-1_amd64.deb && WAZUH_MANAGER=MANAGER_ADDRESS WAZUH_AGENT_NAME=ci-linux dpkg -i /tmp/agent.deb >/dev/null && systemctl enable wazuh-agent 2>/dev/null
COPY nixguard-isolate-host.sh nixguard-release-host.sh /var/ossec/active-response/bin/
RUN chown root:wazuh /var/ossec/active-response/bin/nixguard-*.sh && chmod 750 /var/ossec/active-response/bin/nixguard-*.sh
CMD ["/sbin/init"]
DOCKER
MIP=10.123.77.2; OIP=10.123.77.3 # fixed: a stopped container would lose its address to the next one that starts
docker network create --subnet 10.123.77.0/24 $NET >/dev/null
docker build --progress=plain "${PROXY[@]}" --build-arg "VERSION=$VERSION" --target manager -t $M "$BUILD" >"$BUILD/log" 2>&1 && docker build --progress=plain "${PROXY[@]}" --build-arg "AGENT_VERSION=$AGENT_VERSION" --target agent -t $A "$BUILD" >"$BUILD/log" 2>&1 || { tail -25 "$BUILD/log"; echo "FAIL: could not build the two machines"; exit 1; }
docker run -d --name $M --network $NET --ip $MIP $M >/dev/null
docker run -d --name $O --network $NET --ip $OIP $M python3 -m http.server 8000 >/dev/null
docker run -d --name $A --network $NET --ip 10.123.77.4 --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp $A bash -c "sed -i s/MANAGER_ADDRESS/$MIP/ /var/ossec/etc/ossec.conf; exec /sbin/init" >/dev/null
# Tries the outside from the moment a real machine would bring its network up, and writes down when it got through.
docker exec -i $A bash -c 'cat > /usr/local/bin/leak; cat > /etc/systemd/system/leak.service <<U
[Unit]
DefaultDependencies=no
After=network-pre.target
Wants=network-pre.target
[Service]
ExecStart=/bin/bash /usr/local/bin/leak
[Install]
WantedBy=sysinit.target
U
sleep 2; systemctl enable leak.service 2>/dev/null' <<LEAK
while :; do timeout 1 bash -c 'exec 3<>/dev/tcp/$OIP/8000' 2>/dev/null && date +%s.%N >> /var/log/leak; sleep 0.1; done
LEAK
check "the agent is active" yes "$([ "$(within 120 active)" != never ] && echo yes)"
sleep 20 # a new agent gets its settings and restarts itself once; a line written during that is not sent
ID=$(manager agent ci-linux | cut -d' ' -f1)
check "before: the outside is reachable" yes "$(yes_no opens "$OIP" 8000)"

echo "--- Restart while isolated"
RUN=$(new_run); manager send "$ID" '!nixguard-isolate-host.sh' "[\"$MIP\",\"$RUN\",\"60\"]" >/dev/null
check "isolated, and the manager knows" yes "$([ "$(within 60 alert "$RUN" '100926 isolated')" != never ] && echo yes)"
check "isolated: the outside is out of reach" no "$(yes_no opens "$OIP" 8000)"
docker exec $A rm -f /var/log/leak
docker restart -t 20 $A >/dev/null
docker exec $A true; echo "         $(date +%T) restarted; agent back with its manager after $(within 90 agent_line) s"
check "after the restart: isolated again" no "$(yes_no opens "$OIP" 8000)"
check "after the restart: the rules are there" 1 "$(docker exec $A nft list tables | grep -c nixguard_isolate)"
check "during the restart nothing got out" 0 "$(docker exec $A bash -c 'systemctl is-active -q leak && cat /var/log/leak 2>/dev/null | wc -l')"
check "the agent is connected to its manager" yes "$(yes_no agent_line)"
check "the manager sees it as active" yes "$([ "$(within 90 active)" != never ] && echo yes)"
RUN=$(new_run); manager send "$ID" '!nixguard-release-host.sh' "[\"$RUN\"]" >/dev/null
check "release from the manager still works" yes "$([ "$(within 60 alert "$RUN" '100928 released')" != never ] && echo yes)"
check "released: the outside is reachable" yes "$(yes_no opens "$OIP" 8000)"
check "released: nothing is left" "" "$(docker exec $A bash -c "ls -d $STATE /etc/systemd/system/nixguard-isolate* 2>/dev/null; nft list tables | grep nixguard; grep nixguard-isolate /etc/hosts")"

echo "--- The manager disappears while the machine is isolated"
RUN=$(new_run); manager send "$ID" '!nixguard-isolate-host.sh' "[\"$MIP\",\"$RUN\",\"60\"]" >/dev/null
check "isolated once more" yes "$([ "$(within 60 alert "$RUN" '100926 isolated')" != never ] && echo yes)"
docker stop -t 1 $M >/dev/null
sleep 5
check "without its manager it stays isolated" no "$(yes_no opens "$OIP" 8000)"
docker restart -t 20 $A >/dev/null; sleep 5
check "restarted with no manager: still isolated" no "$(yes_no opens "$OIP" 8000)"
docker exec $A bash -c "echo \$((\$(date +%s) + 20)) > $STATE/expires_at" # the end comes in 20 seconds instead of 60 minutes
took=$(within 150 opens "$OIP" 8000)
check "at its end the machine releases itself, with no manager" yes "$([ "$took" != never ] && [ "$took" -ge 10 ] && echo yes)"
echo "         after $took s"
sleep 3
check "nothing is left" "" "$(docker exec $A bash -c "ls -d $STATE /etc/systemd/system/nixguard-isolate* 2>/dev/null; nft list tables | grep nixguard")"
docker start $M >/dev/null
check "when the manager is back it hears about the release" yes "$([ "$(within 180 alert "$RUN" '100928 expired')" != never ] && echo yes)"

echo "--- The agent is removed while the machine is isolated"
within 90 active >/dev/null
RUN=$(new_run); manager send "$ID" '!nixguard-isolate-host.sh' "[\"$MIP\",\"$RUN\",\"60\"]" >/dev/null
check "isolated a third time" yes "$([ "$(within 60 alert "$RUN" '100926 isolated')" != never ] && echo yes)"
docker exec $A bash -c "systemctl stop wazuh-agent; rm -rf /var/ossec; echo 1000 > $STATE/expires_at"
check "with the agent gone it still releases itself" yes "$([ "$(within 150 opens "$OIP" 8000)" != never ] && echo yes)"

echo "$PASSES passed, $FAILS failed"
if [ "$FAILS" != 0 ]; then docker exec $A cat /var/ossec/logs/active-responses.log; docker exec $A journalctl -u 'nixguard-isolate*' --no-pager | tail -30; fi
[ "$FAILS" = 0 ]
