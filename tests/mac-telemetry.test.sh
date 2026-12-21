#!/bin/bash
# shellcheck disable=SC2016  # the greps below look for literal $variables in the scripts
# Checks for mac/config/fim.conf (persistence and AI agent config telemetry) and how the setup script applies it: the
# file is well-formed, watches the launchd folders and the MCP configs, never sends file contents, its 10-minute
# command runs in sh, and the setup script's syscheck tuning edits only the agent's own block, not the appended one.
# Run: bash tests/mac-telemetry.test.sh   (needs bash, perl, python3)
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
FIM="$ROOT/mac/config/fim.conf"
SETUP="$ROOT/mac/agent-automatic-setup.sh"
UPDATE="$ROOT/mac/update-active-response.sh"
FAILS=0
PASSES=0
check() {
    if [ "$2" = "0" ]; then PASSES=$((PASSES + 1)); else FAILS=$((FAILS + 1)); echo "FAIL: $1"; fi
}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

python3 -c 'import sys, xml.etree.ElementTree as ET; ET.fromstring("<root>" + open(sys.argv[1]).read() + "</root>")' "$FIM"
check "fim.conf is well-formed XML" $?
for path in /Library/LaunchAgents /Library/LaunchDaemons /Users/\*/Library/LaunchAgents /Users/\*/.cursor/mcp.json \
    "/Users/*/Library/Application Support/Claude/claude_desktop_config.json" /Users/\*/.codex/config.toml; do
    grep -qF "$path" "$FIM"; check "watches $path" $?
done
! grep -q 'report_changes="yes"' "$FIM"; check "never sends file contents (report_changes off)" $?
grep -q '<alias>nixguard-mac-persistence</alias>' "$FIM"; check "persistence list has its alias" $?
grep -q '<frequency>600</frequency>' "$FIM"; check "persistence list every 10 minutes" $?

cmd=$(python3 -c 'import sys, xml.etree.ElementTree as ET; print(ET.fromstring("<root>" + open(sys.argv[1]).read() + "</root>").find(".//command").text)' "$FIM")
sh -c "$cmd" >/dev/null; check "persistence command runs in sh with nothing to list" $?
mkdir -p "$WORK/LaunchAgents"
: > "$WORK/LaunchAgents/com.example.agent.plist"; : > "$WORK/LaunchAgents/notes.txt"
out=$(sh -c "${cmd//\/Library\/LaunchAgents/$WORK/LaunchAgents}")
[ "$out" = "$WORK/LaunchAgents/com.example.agent.plist" ]; check "persistence command lists plist names only (got: $out)" $?

# The setup script's tuning (its perl lines) on an ossec.conf with fim.conf appended.
conf="$WORK/ossec.conf"
printf '%s\n' '<ossec_config>' '  <syscheck>' '    <directories>/etc</directories>' '  </syscheck>' '</ossec_config>' > "$conf"
cat "$FIM" >> "$conf"
export ossecConfPath="$conf"  # read by the eval'd perl lines
while IFS= read -r line; do eval "$line"; done < <(grep -E '^\s+perl -0 -i -pe' "$SETUP")
[ "$(grep -c '<max_eps>50</max_eps>' "$conf")" = "1" ]; check "tuning added once" $?
[ "$(grep -c '<nodiff>/bin</nodiff>' "$conf")" = "1" ]; check "nodiff added once" $?
python3 -c 'import sys, xml.etree.ElementTree as ET
r = ET.fromstring("<root>" + open(sys.argv[1]).read() + "</root>")
blocks = r.findall("ossec_config/syscheck")
assert len(blocks) == 2 and blocks[0].find("max_eps") is not None and blocks[1].find("max_eps") is None' "$conf"
check "only the agent's own syscheck block is tuned, and the file stays well-formed" $?

grep -q 'grep -q "nixguard-mac-persistence" "$ossecConfPath"' "$SETUP"; check "setup appends fim.conf once" $?
grep -q '! grep -q "nixguard-mac-persistence" "$CONF"' "$UPDATE"; check "update appends fim.conf once" $?
bash -n "$SETUP" && bash -n "$UPDATE"; check "setup and update scripts parse" $?

echo "mac-telemetry: $PASSES passed, $FAILS failed"
[ "$FAILS" = "0" ]
