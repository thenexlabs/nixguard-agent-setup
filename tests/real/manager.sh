#!/bin/bash
# The Wazuh manager of the real-machine test (tests/real/isolate_real.py), inside a throwaway Linux VM on the test
# machine. The only account it uses is the one every fresh Wazuh install ships with, on an API nobody else can reach.
#   manager.sh install <version> <rules file>    manager.sh send <agent id> <script> <arguments as JSON>
#   manager.sh scan <agent id>    manager.sh files    manager.sh seen <location> <text>
#   manager.sh sca <agent id> <policy id>   prints "<check> <result>" lines
#   manager.sh agent <name>   prints "<id> <status>"      manager.sh alerts <run id>   prints "<rule> <reason>" lines
set -eu
API=https://127.0.0.1:55000

api() { # <method> <path> [body]
    local token
    token=$(curl -sk --noproxy '*' -m 20 -u wazuh:wazuh -X POST "$API/security/user/authenticate?raw=true")
    curl -sk --noproxy '*' -m 60 -X "$1" -H "Authorization: Bearer $token" -H 'Content-Type: application/json' ${3:+-d "$3"} "$API$2"
}

case "$1" in
    install)
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq curl lsb-release python3 adduser >/dev/null
        curl -fsS -o /tmp/manager.deb "https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-manager/wazuh-manager_$2-1_amd64.deb"
        dpkg -i /tmp/manager.deb >/dev/null
        # Not part of this test, and it downloads a large database.
        sed -i '/<vulnerability-detection>/,/<\/vulnerability-detection>/s/<enabled>yes/<enabled>no/' /var/ossec/etc/ossec.conf
        # Keeps every event, also those that raise no alert: what "trace" looks through.
        sed -i 's/<logall_json>no/<logall_json>yes/' /var/ossec/etc/ossec.conf
        install -m 660 -o wazuh -g wazuh "$3" /var/ossec/etc/rules/nixguard_ar_rules.xml
        /var/ossec/bin/wazuh-analysisd -t
        /var/ossec/bin/wazuh-control start
        for _ in $(seq 60); do
            if api GET / 2>/dev/null | grep -q api_version; then echo "manager is up"; exit 0; fi
            sleep 3
        done
        echo "the manager's API did not come up" >&2; tail -30 /var/ossec/logs/api.log >&2; exit 1 ;;
    agent)
        api GET "/agents?name=$2&select=id,status" | python3 -c 'import json, sys
for a in json.load(sys.stdin)["data"]["affected_items"]: print(a["id"], a["status"])' ;;
    sca)
        api GET "/sca/$2/checks/$3?limit=100&select=id,result" | python3 -c 'import json, sys
for c in json.load(sys.stdin).get("data", {}).get("affected_items", []): print(c["id"], c["result"])' ;;
    send)
        # The same call the NixGuard app makes (nix-chat app/api/lib/hostIsolation.ts, deliver).
        api PUT "/active-response?agents_list=$2" "{\"command\":\"$3\",\"arguments\":$4}" ;;
    alerts)
        python3 - "$2" <<'PY'
import json, sys
for line in open("/var/ossec/logs/alerts/alerts.json", encoding="utf-8", errors="replace"):
    if sys.argv[1] in line and line.endswith("\n"): # the manager may still be writing the last one; the next look has it
        alert = json.loads(line)
        print(alert["rule"]["id"], alert["data"]["nixguard"]["reason"])
PY
        ;;
    scan) # <agent id>: look at the watched files now
        api PUT "/syscheck?agents_list=$2" ;;
    files) # one "<rule>\t<what happened>\t<path>\t<what changed>" line for every alert about a file
        python3 - <<'PY'
import json
for line in open("/var/ossec/logs/alerts/alerts.json", encoding="utf-8", errors="replace"):
    if '"syscheck"' in line and line.endswith("\n"): # not one that is still being written
        alert = json.loads(line)
        if "path" in alert.get("syscheck", {}):
            print(alert["rule"]["id"], alert["syscheck"].get("event"), alert["syscheck"]["path"], ",".join(alert["syscheck"].get("changed_attributes", [])), sep="\t")
PY
        ;;
    seen) # <location> <text>: how many events from there hold the text
        grep -F "\"location\":\"$2\"" /var/ossec/logs/archives/archives.json | grep -cF -- "$3" || true ;;
    trace) # <text>: where a result went missing
        echo "in archives.json: $(grep -c -- "$2" /var/ossec/logs/archives/archives.json) of $(wc -l < /var/ossec/logs/archives/archives.json) events"
        grep -- "$2" /var/ossec/logs/archives/archives.json | tail -3 | cut -c1-900
        grep -o '"location":"[^"]*"' /var/ossec/logs/archives/archives.json | sort | uniq -c | sort -rn | head -12
        grep -v INFO /var/ossec/logs/ossec.log | tail -12 ;;
    echo) # a service on this VM that is not Wazuh: what an isolated machine must not reach
        exec python3 -c 'import socketserver
class Echo(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile: self.wfile.write(line)
class Server(socketserver.ThreadingTCPServer): allow_reuse_address = True
Server(("0.0.0.0", 9099), Echo).serve_forever()' ;;
    protocols) # <address> <number ...>: which of these IP protocols arrive from there within 8 seconds
        shift
        python3 - "$@" <<'IN'
import select, socket, sys, time
source, numbers = sys.argv[1], sorted(map(int, sys.argv[2:]))
listening = {socket.socket(socket.AF_INET, socket.SOCK_RAW, n): n for n in numbers}
arrived, end = set(), time.time() + 8
while time.time() < end:
    for s in select.select(list(listening), [], [], 1)[0]:
        if s.recvfrom(65535)[1][0] == source:
            arrived.add(listening[s])
print("arrived:", *sorted(arrived))
IN
        ;;
    reach) # <address> <port>: can this VM open a connection to the test machine?
        timeout 5 bash -c "exec 3<>/dev/tcp/$2/$3" 2>/dev/null && echo yes || echo no ;;
esac
