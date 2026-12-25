#!/bin/bash
# The real setup on Amazon Linux 2 and 2023, both at once, against a real Wazuh manager. Each machine is Amazon's own
# container image with systemd, and has the packages of a small install: no jq, no firewall tool, on 2023 no cron.
# It is not an EC2 machine: no SELinux, and the kernel is this computer's, so auditd itself can't run in it.
# Needs Docker and python3; uses ports 1514, 1515, 55000 and 8099 of this computer. About 3 minutes.
#   bash tests/real/amazon-linux.sh
set -u
cd "$(dirname "$0")/../.." || exit 1
WORK=$(mktemp -d); M=nga-manager; BASE=http://127.0.0.1:8099
API_PASSWORD='MyS3cr37P450r.*-'
clean() { docker rm -f $M nga-2 nga-2023 >/dev/null 2>&1; [ -z "${WEB:-}" ] || kill "$WEB"; rm -rf "$WORK"; }
for p in 1514 1515 55000 8099; do ! (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null || { echo "Port $p is in use on this computer (another test run?)."; exit 1; }; done
trap clean EXIT
docker rm -f $M nga-2 nga-2023 >/dev/null 2>&1

# Packages come through the proxy of the computer that runs this, where it has one.
CA="${NODE_EXTRA_CA_CERTS:-${SSL_CERT_FILE:-}}"
[ -n "$CA" ] && cp "$CA" "$WORK/ca.crt" || : > "$WORK/ca.crt"
cat > "$WORK/Dockerfile" <<'DOCKER'
ARG V=2023
FROM amazonlinux:${V}
ARG V
ARG HTTPS_PROXY
COPY ca.crt /etc/pki/ca-trust/source/anchors/test.crt
# The addresses EC2 machines use for the same packages.
RUN update-ca-trust; sed -i -e 's#https://cdn.amazonlinux.com/al2023/#https://al2023-repos-us-east-1-de612dc2.s3.dualstack.us-east-1.amazonaws.com/#' -e 's#$awsproto://$amazonlinux.$awsregion.$awsdomain/#https://amazonlinux-2-repos-us-east-1.s3.dualstack.us-east-1.amazonaws.com/#' /etc/yum.repos.d/*.repo; \
    if [ -n "$HTTPS_PROXY" ]; then [ -e /etc/dnf/dnf.conf ] && c=/etc/dnf/dnf.conf || c=/etc/yum.conf; echo "proxy=$HTTPS_PROXY" >> $c; echo "https_proxy=$HTTPS_PROXY" >> /etc/wgetrc; echo "proxy=$HTTPS_PROXY" > /root/.curlrc; fi; \
    yum install -y -q systemd sudo procps-ng util-linux hostname iproute $([ "$V" = 2 ] && echo cronie audit rsyslog); \
    systemctl mask systemd-networkd.service systemd-networkd.socket systemd-networkd-wait-online.service # the network is the container's
CMD ["/sbin/init"]
DOCKER
for v in 2 2023; do
    docker build -q --network host --build-arg "HTTPS_PROXY=${HTTPS_PROXY:-}" --build-arg V=$v -t nga:$v "$WORK" >"$WORK/build-$v" 2>&1 || touch "$WORK/no-build" &
done
docker run -d --name $M -e API_USERNAME=wazuh-wui -e "API_PASSWORD=$API_PASSWORD" -p 1514:1514 -p 1515:1515 -p 55000:55000 wazuh/wazuh-manager:4.9.1 >/dev/null || exit 1
wait
[ ! -e "$WORK/no-build" ] || { tail -5 "$WORK"/build-*; exit 1; }

# This working copy's files instead of the published ones.
python3 -m http.server 8099 --bind 127.0.0.1 >/dev/null 2>&1 & WEB=$!
sed "s#https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main#$BASE#" linux/agent-automatic-setup.sh > "$WORK/setup.sh"
cp linux/agent-automatic-remove.sh "$WORK/remove.sh"

TOKEN=""
for _ in $(seq 60); do
    TOKEN=$(curl -sk -u "wazuh-wui:$API_PASSWORD" -X POST 'https://127.0.0.1:55000/security/user/authenticate?raw=true'); case "$TOKEN" in eyJ*) break ;; esac; sleep 3
done
case "$TOKEN" in eyJ*) ;; *) echo "FAIL: the manager did not start"; exit 1 ;; esac
api() { curl -sk -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' "$@"; }
field() { python3 -c 'import json,sys
try:
    d = json.load(sys.stdin)["data"]
    for k in sys.argv[1].split("."): d = d[int(k)] if k.isdigit() else d[k]
    print(d)
except (ValueError, KeyError, IndexError, TypeError): pass' "$1"; }

machine() { # <2|2023>
    local v=$1 c=nga-$1 failed=0 code id pid i conf
    check() { if eval "$2"; then echo "PASS $v: $1"; else echo "FAIL $v: $1"; failed=1; fi; }
    in_() { docker exec "$c" "$@"; }
    log() { cat "$WORK/log-$v"; }
    agent_id() { for i in $(seq 20); do id=$(api "https://127.0.0.1:55000/agents?name=ci-amazon-$v&select=id" | field affected_items.0.id); [ -z "$id" ] || break; sleep 3; done; echo "$id"; }
    setup() { in_ bash /root/setup.sh 127.0.0.1 "ci-amazon-$v" --requires-encryption --soc2 > "$WORK/log-$v" 2>&1; code=$?; }
    until_() { for i in $(seq "$1"); do eval "$2" && return; sleep 3; done; return 1; }
    docker run -d --name "$c" --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp --network host nga:"$v" >/dev/null
    for i in $(seq 30); do in_ systemctl is-system-running 2>/dev/null | grep -q 'running\|degraded' && break; sleep 1; done
    docker cp -q "$WORK/setup.sh" "$c:/root/setup.sh"; docker cp -q "$WORK/remove.sh" "$c:/root/remove.sh"
    in_ cp /etc/os-release /root/os-release; conf=/etc/yum.conf; ! in_ test -e /etc/dnf/dnf.conf || conf=/etc/dnf/dnf.conf; in_ cp "$conf" /root/yum.conf

    in_ sed -i 's/^VERSION_ID=.*/VERSION_ID="2018.03"/' /etc/os-release
    setup
    check "an older Amazon Linux is refused by name, with nothing changed" "[ $code = 1 ] && log | grep -q 'Amazon Linux 2018.03 is not supported' && ! in_ command -v jq >/dev/null && ! in_ test -e /var/ossec"
    in_ cp /root/os-release /etc/os-release

    in_ sed -i -e 's/^proxy=.*//' -e '$aproxy=http://127.0.0.1:9' "$conf"
    setup
    check "without Amazon's packages it stops and says why" "[ $code = 1 ] && log | grep -q 'could not install .*jq' && ! in_ test -e /var/ossec"
    in_ cp /root/yum.conf "$conf"

    setup
    check "the setup ends well" "[ $code = 0 ]"
    # The kernel takes no audit rules from a container.
    check "and downloads everything" "! log | grep -v 'could not load the audit rules' | grep -q 'could not\|not complete\|WARNING'"
    [ $failed = 0 ] || log | tail -30
    check "jq, wget, auditctl, iptables and cron are there" "in_ bash -c 'for t in curl jq wget auditctl iptables crontab; do command -v \$t || exit 1; done' >/dev/null"
    check "cron runs the disk encryption check" "in_ systemctl is-active -q crond && in_ crontab -l | grep -q luks_check.sh"
    check "no audit rule file turns auditing off" "{ [ $v = 2 ] || in_ grep -q '^# Turned off by NixGuard.*task,never' /etc/audit/rules.d/audit.rules; } && ! in_ grep -rqE '^-a +(task,never|never,task)' /etc/audit"
    check "the agent reads its settings without a fault" "in_ /var/ossec/bin/wazuh-agentd -t"
    id=$(agent_id)
    check "the manager sees the agent as active, on Amazon Linux" "until_ 40 '[ \"\$(api \"https://127.0.0.1:55000/agents?agents_list=$id&select=status,os.platform\" | field affected_items.0.status)\" = active ]' && [ \"\$(api \"https://127.0.0.1:55000/agents?agents_list=$id&select=os.platform\" | field affected_items.0.os.platform)\" = amzn ]"
    check "the SOC 2 checks give results" "until_ 40 'api \"https://127.0.0.1:55000/sca/$id\" | grep -q nixguard_soc2'"
    check "and so do the CIS checks for this version" "until_ 40 'api \"https://127.0.0.1:55000/sca/$id\" | grep -q cis_amazon_linux_$v'"
    check "the agent reads the system journal" "until_ 20 'in_ grep -q \"Monitoring journal entries\" /var/ossec/logs/ossec.log'"
    in_ logger -t sshd -p authpriv.info 'Failed password for invalid user nixtest from 203.0.113.9 port 4022 ssh2'
    check "a failed SSH sign-in raises an alert on the manager" "until_ 20 'docker exec $M grep -h \"\\\"id\\\":\\\"$id\\\"\" /var/ossec/logs/alerts/alerts.json | grep -q \"invalid user nixtest\"'"

    in_ cat /var/ossec/logs/ossec.log > "$WORK/agent-$v"

    # In a network of its own, so this computer's firewall is never touched.
    in_ unshare -n bash -c 'echo "{\"parameters\":{\"program\":\"nixguard-block-ip\",\"extra_args\":[\"203.0.113.9\",\"ngr-0123456789abcdef\"]}}" | /var/ossec/active-response/bin/nixguard-remediate.sh; iptables -S INPUT' > "$WORK/block-$v" 2>&1
    check "an address can be blocked" "grep -q '203.0.113.9.*nixguard-block.*DROP' '$WORK/block-$v'"

    in_ rpm -e jq; in_ sed -i -e 's/^proxy=.*//' -e '$aproxy=http://127.0.0.1:9' "$conf"
    pid=$(in_ pgrep -x wazuh-agentd)
    setup
    check "a second setup that can't get its packages leaves the old agent running" "[ $code = 1 ] && log | grep -q untouched && [ -n '$pid' ] && [ '$pid' = \"\$(in_ pgrep -x wazuh-agentd)\" ]"
    in_ cp /root/yum.conf "$conf"
    setup
    check "a second setup works" "[ $code = 0 ] && in_ systemctl is-active -q wazuh-agent && [ \"\$(in_ crontab -l | grep -c luks_check.sh)\" = 1 ]"
    in_ bash /root/remove.sh >"$WORK/log-$v" 2>&1
    check "the uninstall takes the agent away" "in_ true && ! in_ rpm -q wazuh-agent >/dev/null && ! in_ pgrep -x wazuh-agentd >/dev/null"
    [ $failed = 0 ] || { echo "--- $v: the agent's log"; tail -25 "$WORK/agent-$v"; }
    return $failed
}
machine 2 > "$WORK/out-2" 2>&1 & A=$!
machine 2023 > "$WORK/out-2023" 2>&1 & B=$!
wait $A; a=$?; wait $B; b=$?
cat "$WORK/out-2" "$WORK/out-2023"
[ $a = 0 ] && [ $b = 0 ] && echo "All passed." || exit 1
