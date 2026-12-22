#!/bin/bash
# The Wazuh manager of the real-machine test (tests/real/isolate_real.py), inside a throwaway Linux VM on the test
# machine. The only account it uses is the one every fresh Wazuh install ships with, on an API nobody else can reach.
#   manager.sh install <version> <rules file>    manager.sh send <agent id> <script> <arguments as JSON>
#   manager.sh scan <agent id>    manager.sh files    manager.sh seen <location> <text>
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
        for CHANNEL in 'Microsoft-Windows-Windows Defender/Operational' 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'; do
          printf '\n<agent_config os="Windows">\n  <localfile>\n    <location>%s</location>\n    <log_format>eventchannel</log_format>\n  </localfile>\n</agent_config>\n' "$CHANNEL" >> /var/ossec/etc/shared/default/agent.conf
        done
        /var/ossec/bin/wazuh-control start
        for _ in $(seq 60); do
            if api GET / 2>/dev/null | grep -q api_version; then echo "manager is up"; exit 0; fi
            sleep 3
        done
        echo "the manager's API did not come up" >&2; tail -30 /var/ossec/logs/api.log >&2; exit 1 ;;
    agent)
        api GET "/agents?name=$2&select=id,status" | python3 -c 'import json, sys
for a in json.load(sys.stdin)["data"]["affected_items"]: print(a["id"], a["status"])' ;;
    send)
        # The same call the NixGuard app makes (nix-chat app/api/lib/hostIsolation.ts, deliver).
        api PUT "/active-response?agents_list=$2" "{\"command\":\"$3\",\"arguments\":$4}" ;;
    alerts)
        python3 - "$2" <<'PY'
import json, sys
for line in open("/var/ossec/logs/alerts/alerts.json", encoding="utf-8", errors="replace"):
    if sys.argv[1] in line:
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
    if '"syscheck"' in line:
        alert = json.loads(line)
        if "path" in alert.get("syscheck", {}):
            print(alert["rule"]["id"], alert["syscheck"].get("event"), alert["syscheck"]["path"], ",".join(alert["syscheck"].get("changed_attributes", [])), sep="\t")
PY
        ;;
    seen) # <location> <text>: how many events from there hold the text
        grep -F "\"location\":\"$2\"" /var/ossec/logs/archives/archives.json | grep -cF -- "$3" || true ;;
    all) # <skip>: every alert after the first <skip>, short
        python3 - "$2" <<'PY'
import json, sys
for n, line in enumerate(open("/var/ossec/logs/alerts/alerts.json", encoding="utf-8", errors="replace")):
    if n < int(sys.argv[1]): continue
    try: a = json.loads(line)
    except ValueError: a = {"rule": {"level": 0, "id": "?", "description": "unreadable"}}
    s = a.get("syscheck", {})
    print(json.dumps({"l": a["rule"]["level"], "r": a["rule"]["id"], "d": a["rule"]["description"], "g": a.get("agent", {}).get("id"), "t": a.get("data", {}).get("title") or a.get("full_log", "")[:200], "f": a.get("data", {}).get("file"), "loc": a.get("location"), "e": s.get("event"), "p": s.get("path"), "a": ",".join(s.get("changed_attributes", []))}))
PY
        ;;
    bundle) tar -czf /opt/nixguard-test/logs.tgz -C /var/ossec/logs alerts/alerts.json archives/archives.json ;;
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
    reach) # <address> <port>: can this VM open a connection to the test machine?
        timeout 5 bash -c "exec 3<>/dev/tcp/$2/$3" 2>/dev/null && echo yes || echo no ;;
esac
