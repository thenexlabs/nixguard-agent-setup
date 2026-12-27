#!/bin/bash
# Updates only NixGuard's active-response scripts on a Mac that already runs the NixGuard Wazuh agent.
# The setup script downloads these scripts once, at install, and re-running it reinstalls (and re-enrolls) the agent;
# this replaces just the scripts, so the agent keeps its ID and history. The agent restarts once, only if it did not
# report the results of the scripts to the manager yet.
# Run: curl -fsSLO https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/mac/update-active-response.sh
#      sudo bash update-active-response.sh
set -eu

AR_DIR="/Library/Ossec/active-response/bin"
BASE_URL="https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/mac/active-response"

if [ "$(id -u)" != "0" ]; then echo "Run as root (sudo)." >&2; exit 1; fi
if [ ! -d "$AR_DIR" ]; then echo "$AR_DIR not found: install the NixGuard agent first (agent-automatic-setup.sh)." >&2; exit 1; fi
command -v jq >/dev/null 2>&1 || echo "WARNING: jq is missing; nixguard-remediate and nixguard-unblock-ip need it (brew install jq). nixguard-harden does not." >&2

for script in nixguard-remediate.sh nixguard-unblock-ip.sh nixguard-harden.sh nixguard-release-host.sh nixguard-isolate-host.sh; do
    tmp=$(mktemp)
    # Download to a temp file first, so a failed download never leaves a half-written script in place.
    if curl -fsSL --retry 7 --retry-max-time 180 -o "$tmp" "$BASE_URL/$script" && bash -n "$tmp"; then
        install -m 750 -o root -g wazuh "$tmp" "$AR_DIR/$script"
        echo "Updated $AR_DIR/$script"
    else
        echo "ERROR: could not download $script; the installed copy (if any) is unchanged." >&2
        rm -f "$tmp"; exit 1
    fi
    rm -f "$tmp"
done
# The SOC 2 checks, only where they were installed (setup with --soc2).
SCA_DIR="/Library/Ossec/ruleset/sca"
if [ -f "$SCA_DIR/sca_soc2_macos.yml" ]; then
    tmp=$(mktemp)
    if curl -fsSL --retry 7 --retry-max-time 180 -o "$tmp" "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/sca/sca_soc2_macos.yml" && grep -q '^policy:' "$tmp"; then
        install -m 640 -o root -g wazuh "$tmp" "$SCA_DIR/sca_soc2_macos.yml"
        echo "Updated $SCA_DIR/sca_soc2_macos.yml (loads at the agent's next restart)"
    else
        echo "WARNING: could not update the SOC 2 checks; the scripts above are updated." >&2
    fi
    rm -f "$tmp"
fi
# Wazuh's macOS installer writes an ossec.conf that does not read active-responses.log, so the manager, and NixGuard,
# never heard how a fix on this Mac went. The old file goes back if the agent does not accept the new one.
CONF="/Library/Ossec/etc/ossec.conf"
if [ -s "$CONF" ] && ! grep -q "<location>/Library/Ossec/logs/active-responses.log</location>" "$CONF"; then
    cp -p "$CONF" "$CONF.nixguard-backup"
    printf '%s\n' '<ossec_config>' '  <localfile>' '    <location>/Library/Ossec/logs/active-responses.log</location>' '    <log_format>syslog</log_format>' '  </localfile>' '</ossec_config>' >> "$CONF"
    if /Library/Ossec/bin/wazuh-logcollector -t && /Library/Ossec/bin/wazuh-control restart; then
        rm -f "$CONF.nixguard-backup"
        echo "The agent now reports the result of every fix to the manager."
    else
        cat "$CONF.nixguard-backup" > "$CONF"; rm -f "$CONF.nixguard-backup"
        /Library/Ossec/bin/wazuh-control restart || true
        echo "ERROR: the agent did not accept the new configuration; it is as it was. The scripts are updated." >&2
        exit 1
    fi
fi
echo "NixGuard active-response scripts are up to date."
