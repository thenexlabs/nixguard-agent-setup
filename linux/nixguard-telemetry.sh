#!/bin/bash
# NixGuard endpoint telemetry (Linux): Linux audit watches that record which program opened, for reading, a browser's
# saved passwords or cookies, an SSH private key, or an AI coding agent's MCP config. Only the path and the program
# (its path, command line, user and parent process id) are recorded, never what the file holds. The Wazuh agent forwards
# the audit log, and NixGuard's manager rules raise an alert when the reader is not the program that owns the file.
#
#   nixguard-telemetry.sh apply    write /etc/audit/rules.d/70-nixguard-telemetry.rules for the files that exist now,
#                                  load it if it changed, make sure the agent reads the audit log
#   nixguard-telemetry.sh remove   delete the rules file and the daily refresh, and load the remaining rules
#
# The setup and update scripts run "apply" and install a daily refresh (/etc/cron.d/nixguard-telemetry), so a browser
# profile or key created later is watched from the next day. Idempotent: an unchanged list loads nothing.
# Limits: audit rules take exact paths, so a .env file anywhere in a project cannot be watched (no wildcards); only
# homes under /home and /root are covered; a watch is reported only once per open, not per read.
# Exit status: 0 done (the last line says what changed), 1 failed. "restart-agent" in the output means ossec.conf
# changed and the caller should restart wazuh-agent.
set -u

ROOT="${NIXGUARD_TELEMETRY_ROOT:-}"
RULES_FILE="$ROOT/etc/audit/rules.d/70-nixguard-telemetry.rules"
CRON_FILE="$ROOT/etc/cron.d/nixguard-telemetry"
OSSEC_CONF="$ROOT/var/ossec/etc/ossec.conf"
SELF_PATH="/var/ossec/bin/nixguard-telemetry.sh"
AUDIT_LOG="/var/log/audit/audit.log"
MAX_WATCHES=300

# Files under a Chromium-family browser profile, a Firefox profile, and the AI agent configs, relative to a home.
CHROMIUM_ROOTS=(.config/google-chrome .config/google-chrome-beta .config/chromium .config/BraveSoftware/Brave-Browser
    .config/microsoft-edge .config/vivaldi snap/chromium/common/chromium)
CHROMIUM_FILES=("Login Data" "Cookies" "Network/Cookies" "Web Data")
FIREFOX_ROOTS=(.mozilla/firefox snap/firefox/common/.mozilla/firefox)
FIREFOX_FILES=(logins.json key4.db cookies.sqlite)
AI_CONFIGS=(.cursor/mcp.json .codeium/windsurf/mcp_config.json .config/Code/User/mcp.json
    .config/Claude/claude_desktop_config.json .gemini/settings.json .codex/config.toml)

# One "-w" line, with the spaces and backslashes in the path escaped the way auditctl (2.8 and later) reads them.
# A path with any other unusual character (newline, tab, control characters) is skipped.
watch_line() {
    local path="$1" key="$2" escaped
    case "$path" in *[[:cntrl:]]*) return ;; esac
    escaped=${path//\\/\\\\}
    escaped=${escaped// /\\ }
    printf -- '-w %s -p r -k %s\n' "$escaped" "$key"
}

homes() {
    local h
    [ -d "$ROOT/root" ] && echo "$ROOT/root"
    for h in "$ROOT"/home/*/; do
        [ -d "$h" ] && [ ! -L "${h%/}" ] && echo "${h%/}"
    done
}

# The watch lines, sorted, for the files that exist now. Paths are written without the test root.
build_rules() {
    local home r p f k
    while IFS= read -r home; do
        for r in "${CHROMIUM_ROOTS[@]}"; do
            [ -d "$home/$r" ] || continue
            for p in "$home/$r"/Default "$home/$r"/Profile\ *; do
                [ -d "$p" ] || continue
                for f in "${CHROMIUM_FILES[@]}"; do
                    [ -f "$p/$f" ] && watch_line "${p#"$ROOT"}/$f" nixguard_browser_creds
                done
            done
        done
        for r in "${FIREFOX_ROOTS[@]}"; do
            [ -d "$home/$r" ] || continue
            for p in "$home/$r"/*/; do
                for f in "${FIREFOX_FILES[@]}"; do
                    [ -f "$p$f" ] && watch_line "${p#"$ROOT"}$f" nixguard_browser_creds
                done
            done
        done
        for k in "$home"/.ssh/id_*; do
            case "$k" in *.pub) continue ;; esac
            [ -f "$k" ] && [ ! -L "$k" ] && watch_line "${k#"$ROOT"}" nixguard_ssh_keys
        done
        for f in "${AI_CONFIGS[@]}"; do
            [ -f "$home/$f" ] && watch_line "${home#"$ROOT"}/$f" nixguard_ai_config
        done
    done < <(homes)
}

render() {
    local lines
    lines=$(build_rules | LC_ALL=C sort -u | head -n "$MAX_WATCHES")
    echo "## NixGuard endpoint telemetry: reads of browser password and cookie stores, SSH private keys and AI agent"
    echo "## MCP configs (path and program only). Written by $SELF_PATH; rewritten daily, do not edit."
    # -i: a watch whose folder was deleted since the last refresh must not stop the rules after it from loading.
    echo "-i"
    [ -n "$lines" ] && echo "$lines"
    return 0
}

load_rules() {
    [ -n "$ROOT" ] && return 0
    if [ "$(auditctl -s 2>/dev/null | awk '$1 == "enabled" {print $2}')" = "2" ]; then
        echo "audit rules are locked (-e 2) until the next reboot; the new watches load then" >&2
        return 0
    fi
    if command -v augenrules >/dev/null 2>&1; then
        augenrules --load >/dev/null 2>&1 || { echo "augenrules --load failed" >&2; return 1; }
    else
        auditctl -R "$RULES_FILE" >/dev/null 2>&1 || { echo "auditctl -R failed" >&2; return 1; }
    fi
}

# The agent reads the audit log (most installs already do: the package adds it when auditd is present).
ensure_audit_localfile() {
    [ -f "$OSSEC_CONF" ] || return 0
    grep -q "<location>$AUDIT_LOG</location>" "$OSSEC_CONF" && return 0
    local tmp
    tmp=$(mktemp)
    awk -v loc="$AUDIT_LOG" '
        { lines[NR] = $0; if ($0 ~ /<\/ossec_config>/) last = NR }
        END {
            for (i = 1; i <= NR; i++) {
                if (i == last) {
                    print "  <localfile>"
                    print "    <log_format>audit</log_format>"
                    print "    <location>" loc "</location>"
                    print "  </localfile>"
                }
                print lines[i]
            }
        }' "$OSSEC_CONF" > "$tmp" && cat "$tmp" > "$OSSEC_CONF"
    rm -f "$tmp"
    echo "restart-agent: ossec.conf now forwards $AUDIT_LOG"
}

apply() {
    local new watches
    new=$(render)
    watches=$(printf '%s\n' "$new" | grep -c '^-w ' || true)
    mkdir -p "$(dirname "$RULES_FILE")"
    if [ -f "$RULES_FILE" ] && [ "$(cat "$RULES_FILE")" = "$new" ]; then
        # Same file, but reload it if the running rules lost the watches (an earlier load failed, or rules were reset).
        if [ -z "$ROOT" ] && [ "$watches" -gt 0 ] && ! auditctl -l 2>/dev/null | grep -Eq '(-k |key=)nixguard_'; then
            load_rules || return 1
            echo "reloaded: $watches watches"
        else
            echo "unchanged: $watches watches"
        fi
    else
        printf '%s\n' "$new" > "$RULES_FILE"
        chmod 640 "$RULES_FILE"
        load_rules || return 1
        echo "loaded: $watches watches"
    fi
    if [ -d "$(dirname "$CRON_FILE")" ] && [ ! -f "$CRON_FILE" ]; then
        printf '%s\n' "# NixGuard: watch browser profiles, SSH keys and AI agent configs created since yesterday" \
            "41 3 * * * root [ -x $SELF_PATH ] && $SELF_PATH apply >/dev/null 2>&1" > "$CRON_FILE"
        chmod 644 "$CRON_FILE"
    fi
    ensure_audit_localfile
}

remove() {
    rm -f "$CRON_FILE"
    if [ -f "$RULES_FILE" ]; then
        rm -f "$RULES_FILE"
        load_rules || return 1
        echo "removed: NixGuard audit watches"
    else
        echo "unchanged: no NixGuard audit watches"
    fi
}

if [ -z "$ROOT" ] && [ "$(id -u)" != "0" ]; then echo "Run as root (sudo)." >&2; exit 1; fi
case "${1:-}" in
    apply) apply ;;
    remove) remove ;;
    *) echo "Usage: $0 apply|remove" >&2; exit 1 ;;
esac
