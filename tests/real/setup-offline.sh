#!/bin/bash
# The whole setup on THIS throwaway machine, then again with NixGuard's downloads blocked, then with the agent's installer
# blocked too: it must say what is missing, and must not take the old agent away when it cannot bring a new one.
#   setup-offline.sh <linux|mac> <the agent's folder>
set -u
os=$1 root=$2 failed=0
sed "s#/nixguard-agent-setup/main\([/\"]\)#/nixguard-agent-setup/${HEAD:-main}\1#" "$os/agent-automatic-setup.sh" > /tmp/setup.sh
check() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; failed=1; fi; }
# shellcheck disable=SC2024
setup() { sudo bash /tmp/setup.sh 127.0.0.1 ci-setup --requires-encryption --soc2 > setup.log 2>&1; code=$?; echo "--- exit $code"; tail -25 setup.log; }
scripts() { sudo ls "$root/active-response/bin" | grep -c '^nixguard-\|^remove-threat'; }
running() { for _ in $(seq 20); do pgrep -x wazuh-agentd >/dev/null && return; sleep 2; done; return 1; }

setup
check "a normal setup ends well" "[ $code = 0 ]"
# On a Mac it does say that it could not register: there is no manager here.
check "and could download everything" "! grep -q 'could not download' setup.log"
check "the scripts are there" "[ \$(scripts) -ge 6 ]"
check "the agent runs" running

echo '127.0.0.1 raw.githubusercontent.com' | sudo tee -a /etc/hosts >/dev/null
setup
check "without NixGuard's downloads the agent is still set up" "[ $code = 0 ] && running"
check "the setup says it is not complete" "grep -q 'not complete' setup.log"
check "and names what is missing" "grep -q 'nixguard-isolate-host.sh: ' setup.log && grep -q 'remove-threat.sh: ' setup.log && grep -q 'sca_soc2' setup.log"
check "no empty script is left behind" "[ -z \"\$(sudo find $root/active-response $root/ruleset/sca -type f -size 0)\" ]"

echo '127.0.0.1 packages.wazuh.com' | sudo tee -a /etc/hosts >/dev/null
pid=$(pgrep -x wazuh-agentd)
setup
check "without the agent's installer the setup stops" "[ $code = 1 ] && grep -q 'could not download the agent' setup.log"
check "and the old agent keeps running" "[ \"\$(pgrep -x wazuh-agentd)\" = '$pid' ]"
sudo sed -i.bak '/^127.0.0.1 \(raw.githubusercontent\|packages.wazuh\).com$/d' /etc/hosts
exit $failed
