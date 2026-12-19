#!/bin/bash
# Checks for linux/nixguard-telemetry.sh against a fake root (NIXGUARD_TELEMETRY_ROOT): which files get an audit watch,
# how paths with spaces are escaped, that a second run changes nothing, that ossec.conf gains the audit log once, and
# that remove takes everything away. No audit rules are loaded (the fake root skips auditctl and augenrules).
# Run: bash tests/linux-telemetry.test.sh
set -u

ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
SCRIPT="$ROOT_DIR/linux/nixguard-telemetry.sh"
FAILS=0
PASSES=0
bash -n "$SCRIPT" || { echo "FAIL: syntax"; exit 1; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
R="$WORK/root"
RULES="$R/etc/audit/rules.d/70-nixguard-telemetry.rules"
CRON="$R/etc/cron.d/nixguard-telemetry"
CONF="$R/var/ossec/etc/ossec.conf"

check() {
    if [ "$2" = "0" ]; then PASSES=$((PASSES + 1)); else FAILS=$((FAILS + 1)); echo "FAIL: $1"; fi
}
has() { grep -qxF -- "$1" "$RULES"; check "rule present: $1" $?; }
hasnt() { ! grep -qF -- "$1" "$RULES"; check "rule absent: $1" $?; }
run() { OUT=$(NIXGUARD_TELEMETRY_ROOT="$R" bash "$SCRIPT" "$@"); STATUS=$?; }

mk() { mkdir -p "$(dirname "$1")"; : > "$1"; }
mkdir -p "$R/etc/cron.d" "$R/var/ossec/etc"
printf '%s\n' '<ossec_config>' '  <client></client>' '</ossec_config>' > "$CONF"
H="$R/home/alice"
mk "$H/.config/google-chrome/Default/Login Data"
mk "$H/.config/google-chrome/Default/Network/Cookies"
mk "$H/.config/google-chrome/Profile 1/Login Data"
mk "$H/.config/google-chrome/Default/History"
mk "$H/.config/BraveSoftware/Brave-Browser/Default/Web Data"
mk "$H/.mozilla/firefox/ab12.default-release/logins.json"
mk "$H/.mozilla/firefox/ab12.default-release/key4.db"
mk "$H/.mozilla/firefox/ab12.default-release/places.sqlite"
mk "$H/.ssh/id_ed25519"
mk "$H/.ssh/id_ed25519.pub"
mk "$H/.ssh/known_hosts"
mk "$H/.cursor/mcp.json"
mk "$H/.codex/config.toml"
mk "$H/projects/app/.env"
mk "$R/root/.config/Claude/claude_desktop_config.json"
mkdir -p "$R/home/bob"

run apply
check "apply exits 0" "$STATUS"
case "$OUT" in *"loaded: 10 watches"*) check "apply reports 10 watches" 0 ;; *) check "apply reports 10 watches (got: $OUT)" 1 ;; esac
has '-w /home/alice/.config/google-chrome/Default/Login\ Data -p r -k nixguard_browser_creds'
has '-w /home/alice/.config/google-chrome/Profile\ 1/Login\ Data -p r -k nixguard_browser_creds'
has '-w /home/alice/.config/google-chrome/Default/Network/Cookies -p r -k nixguard_browser_creds'
has '-w /home/alice/.config/BraveSoftware/Brave-Browser/Default/Web\ Data -p r -k nixguard_browser_creds'
has '-w /home/alice/.mozilla/firefox/ab12.default-release/logins.json -p r -k nixguard_browser_creds'
has '-w /home/alice/.mozilla/firefox/ab12.default-release/key4.db -p r -k nixguard_browser_creds'
has '-w /home/alice/.ssh/id_ed25519 -p r -k nixguard_ssh_keys'
has '-w /home/alice/.cursor/mcp.json -p r -k nixguard_ai_config'
has '-w /root/.config/Claude/claude_desktop_config.json -p r -k nixguard_ai_config'
has '-i'
hasnt 'History'
hasnt 'places.sqlite'
hasnt 'id_ed25519.pub'
hasnt 'known_hosts'
hasnt '.env'
hasnt "$R"
! grep -q -- '-p w\|-p rw\|-p a\|-p x' "$RULES"; check "watches are read-only (-p r)" $?
grep -q 'nixguard-telemetry.sh apply' "$CRON"; check "daily refresh installed" $?
[ "$(grep -c '<location>/var/log/audit/audit.log</location>' "$CONF")" = "1" ]; check "ossec.conf reads the audit log" $?
case "$OUT" in *restart-agent*) check "asks for an agent restart after changing ossec.conf" 0 ;; *) check "asks for an agent restart" 1 ;; esac
grep -q '<log_format>audit</log_format>' "$CONF"; check "audit log format" $?
tail -n 1 "$CONF" | grep -q '</ossec_config>'; check "ossec.conf still ends with </ossec_config>" $?

# Idempotent: nothing new, nothing rewritten, no restart asked.
before=$(md5sum "$RULES" "$CONF" "$CRON")
run apply
check "second apply exits 0" "$STATUS"
case "$OUT" in "unchanged: 10 watches") check "second apply changes nothing" 0 ;; *) check "second apply changes nothing (got: $OUT)" 1 ;; esac
[ "$before" = "$(md5sum "$RULES" "$CONF" "$CRON")" ]; check "files byte for byte the same" $?

# A new browser profile is picked up by the next refresh; a removed one drops out.
mk "$R/home/bob/.config/chromium/Default/Login Data"
rm -rf "$H/.mozilla"
run apply
case "$OUT" in *"loaded: 9 watches"*) check "refresh: 9 watches" 0 ;; *) check "refresh: 9 watches (got: $OUT)" 1 ;; esac
has '-w /home/bob/.config/chromium/Default/Login\ Data -p r -k nixguard_browser_creds'
hasnt 'firefox'

# A backslash in a name is escaped; a newline in a name is skipped.
mk "$H/.config/google-chrome/Profile 2\\x/Login Data"
mk "$H/.config/google-chrome/Profile 3
x/Login Data"
run apply
has '-w /home/alice/.config/google-chrome/Profile\ 2\\x/Login\ Data -p r -k nixguard_browser_creds'
hasnt 'Profile\ 3'

run remove
check "remove exits 0" "$STATUS"
[ ! -e "$RULES" ] && [ ! -e "$CRON" ]; check "remove deletes the rules file and the refresh" $?
run remove
case "$OUT" in *unchanged*) check "second remove changes nothing" 0 ;; *) check "second remove changes nothing" 1 ;; esac

run bogus 2>/dev/null
[ "$STATUS" = "1" ]; check "unknown action refused" $?

echo "linux-telemetry: $PASSES passed, $FAILS failed"
[ "$FAILS" = "0" ]
