#!/bin/bash
# Updates only NixGuard's active-response scripts on a Mac that already runs the NixGuard Wazuh agent.
# The setup script downloads these scripts once, at install, and re-running it reinstalls (and re-enrolls) the agent;
# this replaces just the scripts, so the agent keeps its ID and history. It also adds the persistence telemetry in
# mac/config/fim.conf once (the only time it restarts the agent).
# Run: curl -fsSLO https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/mac/update-active-response.sh
#      sudo bash update-active-response.sh
set -eu

AR_DIR="/Library/Ossec/active-response/bin"
BASE_URL="https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/mac/active-response"

if [ "$(id -u)" != "0" ]; then echo "Run as root (sudo)." >&2; exit 1; fi
if [ ! -d "$AR_DIR" ]; then echo "$AR_DIR not found: install the NixGuard agent first (agent-automatic-setup.sh)." >&2; exit 1; fi
command -v jq >/dev/null 2>&1 || echo "WARNING: jq is missing; the scripts need it (brew install jq)." >&2

for script in nixguard-remediate.sh nixguard-unblock-ip.sh; do
    tmp=$(mktemp)
    # Download to a temp file first, so a failed download never leaves a half-written script in place.
    if curl -fsSL -o "$tmp" "$BASE_URL/$script" && bash -n "$tmp"; then
        install -m 750 -o root -g wazuh "$tmp" "$AR_DIR/$script"
        echo "Updated $AR_DIR/$script"
    else
        echo "ERROR: could not download $script; the installed copy (if any) is unchanged." >&2
        rm -f "$tmp"; exit 1
    fi
    rm -f "$tmp"
done
# Persistence and AI agent config telemetry (mac/config/fim.conf), appended once; the agent restarts to load it and
# keeps its ID.
CONF="/Library/Ossec/etc/ossec.conf"
if [ -f "$CONF" ] && ! grep -q "nixguard-mac-persistence" "$CONF"; then
    tmp=$(mktemp)
    if curl -fsSL -o "$tmp" "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/mac/config/fim.conf" && grep -q "nixguard-mac-persistence" "$tmp"; then
        cp "$CONF" "$CONF.bak.$(date +%s)"
        cat "$tmp" >> "$CONF"
        /Library/Ossec/bin/wazuh-control restart >/dev/null && echo "Added persistence telemetry and restarted the agent"
    else
        echo "WARNING: could not download the persistence telemetry config; the scripts above are updated." >&2
    fi
    rm -f "$tmp"
fi
echo "NixGuard active-response scripts and telemetry are up to date."
