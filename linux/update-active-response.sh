#!/bin/bash
# Updates only NixGuard's active-response scripts on an endpoint that already runs the NixGuard Wazuh agent.
# The setup script downloads these scripts once, at install, and re-running it reinstalls (and re-enrolls) the agent;
# this replaces just the scripts, so the agent keeps its ID and history. No agent restart is needed: Wazuh starts the
# script fresh for every active response.
# Run: curl -fsSLO https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/linux/update-active-response.sh
#      sudo bash update-active-response.sh
set -eu

AR_DIR="/var/ossec/active-response/bin"
BASE_URL="https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/linux/active-response"

if [ "$(id -u)" != "0" ]; then echo "Run as root (sudo)." >&2; exit 1; fi
if [ ! -d "$AR_DIR" ]; then echo "$AR_DIR not found: install the NixGuard agent first (agent-automatic-setup.sh)." >&2; exit 1; fi
command -v jq >/dev/null 2>&1 || echo "WARNING: jq is missing; the scripts need it (apt-get install jq / yum install jq)." >&2

for script in nixguard-remediate.sh nixguard-unblock-ip.sh nixguard-harden.sh nixguard-patch.sh nixguard-drill.sh; do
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
# The post-quantum readiness checks (an SCA policy). The agent loads a new policy when it restarts: use "Re-scan now"
# in NixGuard's Hardening tab, or run systemctl restart wazuh-agent.
SCA_DIR="/var/ossec/ruleset/sca"
tmp=$(mktemp)
if [ -d "$SCA_DIR" ] && curl -fsSL -o "$tmp" "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/sca/sca_pqc_linux.yml" && grep -q '^policy:' "$tmp"; then
    install -m 640 -o root -g wazuh "$tmp" "$SCA_DIR/sca_pqc_linux.yml"
    echo "Updated $SCA_DIR/sca_pqc_linux.yml (loads at the agent's next restart)"
else
    echo "WARNING: could not install the post-quantum readiness checks; the scripts above are updated." >&2
fi
rm -f "$tmp"
# The SOC 2 checks, only where they were installed (setup with --soc2): copies from before 2026-12-19 did not parse,
# so the agent never ran them.
if [ -f "$SCA_DIR/sca_soc2_linux.yml" ]; then
    tmp=$(mktemp)
    if curl -fsSL -o "$tmp" "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/sca/sca_soc2_linux.yml" && grep -q '^policy:' "$tmp"; then
        install -m 640 -o root -g wazuh "$tmp" "$SCA_DIR/sca_soc2_linux.yml"
        echo "Updated $SCA_DIR/sca_soc2_linux.yml (loads at the agent's next restart)"
    else
        echo "WARNING: could not update the SOC 2 checks; the scripts above are updated." >&2
    fi
    rm -f "$tmp"
fi
# Endpoint telemetry (audit watches on browser credential stores, SSH keys and AI agent configs; daily refresh).
tmp=$(mktemp)
if curl -fsSL -o "$tmp" "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/linux/nixguard-telemetry.sh" && bash -n "$tmp"; then
    install -m 750 -o root -g root "$tmp" /var/ossec/bin/nixguard-telemetry.sh
    if out=$(/var/ossec/bin/nixguard-telemetry.sh apply); then
        echo "$out"
        # Only when ossec.conf changed (the agent now reads the audit log); the agent keeps its ID.
        case "$out" in *restart-agent*) systemctl restart wazuh-agent && echo "Restarted wazuh-agent" ;; esac
    else
        echo "WARNING: endpoint telemetry was not applied: $out" >&2
    fi
else
    echo "WARNING: could not install the endpoint telemetry script; the scripts above are updated." >&2
fi
rm -f "$tmp"
echo "NixGuard active-response scripts are up to date."
