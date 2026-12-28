#!/bin/bash
# Usage: sudo ./agent-automatic-setup.sh <manager_ip> <agent_name> [--requires-encryption] [--soc2]

set -e

# Optional flags set by the NixGuard app from the account's compliance standards:
#   --requires-encryption  install the disk-encryption status check
#   --soc2                 install the NixGuard SOC 2 SCA policy locally on this endpoint
# A third positional argument (the API key older install commands passed) is accepted and ignored.
REQUIRES_ENCRYPTION=false
SOC2=false
POSITIONAL=()
for arg in "$@"; do
    case "$arg" in
        --requires-encryption) REQUIRES_ENCRYPTION=true ;;
        --soc2) SOC2=true ;;
        --*) echo "Unknown option: $arg" >&2; exit 1 ;;
        *) POSITIONAL+=("$arg") ;;
    esac
done
set -- "${POSITIONAL[@]}"

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    echo "Error: Invalid number of arguments." >&2
    echo "Usage: sudo $0 <manager_ip> <agent_name> [--requires-encryption] [--soc2]" >&2
    exit 1
fi

MANAGER_IP="$1"
AGENT_NAME="$2"

# What could not be downloaded; said at the end instead of a plain success.
MISSED=()

# How long the setup has spent on downloads that failed, waits included. Up to 4 minutes for the whole setup: a server that
# is busy (GitHub answers "too many requests" to a whole office at once) mostly answers again within one or two.
WAITED=0
patient() { # <command that downloads>: again until it works or the time is up
    local wait=3 since
    while :; do
        since=$SECONDS
        "$@" && return 0
        if [ $((WAITED + SECONDS - since + wait)) -gt 240 ]; then WAITED=$((WAITED + SECONDS - since)); return 1; fi
        echo "The download server did not answer. Trying again in $wait seconds..." >&2
        sleep "$wait"
        WAITED=$((WAITED + SECONDS - since)); wait=$((wait * 2 > 60 ? 60 : wait * 2))
    done
}

# <address> <file> <mode> <what is missing without it>. A failed download never leaves an empty file in place, and never
# ends the setup.
fetch() {
    local tmp
    tmp=$(mktemp)
    if patient wget -q --tries=1 --timeout=30 -O "$tmp" "$1" && [ -s "$tmp" ] && { [[ "$2" != *.sh ]] || bash -n "$tmp"; } \
        && sudo install -m "$3" -o root -g wazuh "$tmp" "$2"; then
        rm -f "$tmp"
    else
        rm -f "$tmp"
        echo "ERROR: could not download $1" >&2
        MISSED+=("$(basename "$2"): $4")
        return 1
    fi
}

say_missed() {
    [ "${#MISSED[@]}" -gt 0 ] || return 0
    echo "WARNING: the NixGuard agent is installed, but the setup is not complete. Could not download:" >&2
    printf '   - %s\n' "${MISSED[@]}" >&2
    echo "   Check that this machine can reach raw.githubusercontent.com, then run the same command again." >&2
}

detect_distro_arch() {
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        distro=$ID
    else
        echo "Error: Cannot detect OS distribution." >&2
        exit 1
    fi

    if [ "$distro" = amzn ] && [ "${VERSION_ID:-}" != 2 ] && [ "${VERSION_ID:-}" != 2023 ]; then
        echo "Error: Amazon Linux ${VERSION_ID:-(unknown version)} is not supported. NixGuard needs Amazon Linux 2 or 2023. Nothing was changed." >&2
        exit 1
    fi

    local raw_arch
    raw_arch=$(uname -m)
    if [ "$raw_arch" = "x86_64" ]; then
        arch="amd64"
        pkg_arch="x86_64"
    elif [ "$raw_arch" = "aarch64" ] || [ "$raw_arch" = "arm64" ]; then
        arch="arm64"
        pkg_arch="aarch64"
    else
        echo "Error: Unsupported architecture: $raw_arch" >&2
        exit 1
    fi
}

# In the system's own folders: the agent runs as root and never sees a copy in somebody's home folder.
has_system_tool() { sudo env PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin sh -c 'command -v "$1"' _ "$1" >/dev/null 2>&1; }

# Amazon Linux: only what this machine lacks. Its own "curl-minimal" clashes with the curl package, and version 2023
# comes without cron and without a firewall tool. Runs before the old agent goes, so a failure here changes nothing.
install_amazon_packages() {
    local missing=()
    has_system_tool curl || missing+=(curl)
    has_system_tool wget || missing+=(wget)
    has_system_tool jq || missing+=(jq)
    has_system_tool auditctl || missing+=(audit)
    # Blocking an attacker's address and isolating a hacked machine need it. Installing it adds no rules.
    has_system_tool iptables || missing+=(iptables)
    # The disk encryption check runs from cron.
    [ "$REQUIRES_ENCRYPTION" != true ] || has_system_tool crontab || missing+=(cronie)
    if [ "${#missing[@]}" -gt 0 ] && ! sudo yum install -y -q "${missing[@]}"; then
        echo "ERROR: could not install ${missing[*]} from Amazon's package repositories. The agent that was here, if any, is untouched." >&2
        echo "Check that this machine can reach the internet (in a private subnet it needs a NAT gateway), then run the same command again." >&2
        exit 1
    fi
    if [ "$REQUIRES_ENCRYPTION" = true ] && ! sudo systemctl enable --now crond; then
        echo "WARNING: cron did not start, so the disk encryption check will not run. Look at: systemctl status crond" >&2
    fi
}

# Amazon Linux 2023 ships "-a task,never", which keeps the kernel from auditing any program. Commented out, not deleted.
# auditd refuses "systemctl restart" there, so the rules are loaded again instead.
allow_amazon_auditing() {
    local rules=/etc/audit/rules.d/audit.rules off='^[[:space:]]*-a[[:space:]]+(task,never|never,task)'
    sudo grep -qsE "$off" "$rules" || return 0
    sudo sed -i -E "s/$off/# Turned off by NixGuard, it stops all auditing: &/" "$rules"
    # Rules locked with "-e 2" stay as they are until a restart, and augenrules may not say so.
    if ! sudo augenrules --load >/dev/null 2>&1 || sudo auditctl -l 2>/dev/null | grep -qE "$off"; then
        echo "WARNING: could not load the audit rules now; they load at the next restart." >&2
    fi
}

install_bootstrap_dependencies() {
    echo "Installing bootstrapping dependencies (curl, jq, wget)..."
    if [ "$distro" = "debian" ] || [ "$distro" = "ubuntu" ] || [ "$distro" = "kali" ]; then
        sudo apt-get update -qq
        sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl jq wget auditd audispd-plugins
    elif [ "$distro" = "amzn" ]; then
        install_amazon_packages
    elif [ "$distro" = "centos" ] || [ "$distro" = "rhel" ] || [ "$distro" = "fedora" ]; then
        sudo yum install -y -q curl jq wget audit
    fi
}

# An isolated host (nixguard-isolate-host.sh) must be released before its agent goes: afterwards nobody could tell it to.
# Its own timer would still release it at the end of its time. Says nothing on a host that is not isolated.
release_if_isolated() {
    local script
    for script in /var/lib/nixguard-isolate/nixguard-release-host.sh /var/ossec/active-response/bin/nixguard-release-host.sh; do
        sudo test -f "$script" || continue
        if ! sudo bash "$script" --if-isolated; then
            echo "ERROR: this machine is isolated by NixGuard and could not be released; the agent was not removed." >&2
            echo "Try: sudo bash $script --local" >&2
            exit 1
        fi
        return 0
    done
}

uninstall_wazuh_agent() {
    echo "Checking for existing Wazuh Agent installations..."
    if systemctl list-units --full --all | grep -Fq 'wazuh-agent'; then
        echo "Stopping and removing existing wazuh-agent..."
        sudo systemctl stop wazuh-agent || true
        if [ "$distro" = "debian" ] || [ "$distro" = "ubuntu" ] || [ "$distro" = "kali" ]; then
            sudo dpkg -r wazuh-agent || true
        elif [ "$distro" = "centos" ] || [ "$distro" = "rhel" ] || [ "$distro" = "fedora" ] || [ "$distro" = "amzn" ]; then
            sudo rpm -e wazuh-agent || true
        fi
    fi
}

fix_auditd() {
    echo "Configuring auditd service..."
    sudo systemctl enable auditd || true
    sudo systemctl start auditd || true
    if [ "$distro" = amzn ]; then allow_amazon_auditing; return 0; fi

    if sudo auditctl -l 2>/dev/null | grep -q '^-a never,task'; then
        sudo sed -i '/^-a never,task/d' /etc/audit/rules.d/audit.rules || true
        sudo systemctl restart auditd || true
    fi
}

configure_syscheck_and_enrollment() {
    local conf="/var/ossec/etc/ossec.conf"
    local backup="${conf}.bak.$(date +%s)"
    sudo cp "$conf" "$backup"
    echo "Created backup of ossec.conf at $backup"

    # 1. Update Manager IP and ensure enrollment block is present
    sudo sed -i "s|<address>MANAGER_IP</address>|<address>${MANAGER_IP}</address>|g" "$conf"

    if ! sudo grep -q "<enrollment>" "$conf"; then
        sudo sed -i "/<client>/a \\\t<enrollment>\\n\\t\\t<enabled>yes</enabled>\\n\\t\\t<manager_address>${MANAGER_IP}</manager_address>\\n\\t\\t<agent_name>${AGENT_NAME}</agent_name>\\n\\t</enrollment>" "$conf"
    fi

    # 2. Extract entire <syscheck> section and replace with an optimized, deterministic configuration
    # Strip existing syscheck block completely to prevent duplicate/conflicting directive loops
    sudo sed -i '/<syscheck>/,/<\/syscheck>/d' "$conf"

    # 3. Append the hardened, throttled <syscheck> block right before </ossec_config>
    # A name nobody on the machine can know beforehand: what is in this file goes into the agent's settings.
    local block
    block=$(mktemp) || return 1
    cat << 'EOF' > "$block"
  <syscheck>
    <disabled>no</disabled>
    <frequency>43200</frequency>
    <scan_on_start>no</scan_on_start>
    
    <!-- THROTTLE CONFIGURATION TO PREVENT 99% CPU SPIKES -->
    <max_eps>25</max_eps>
    <process_priority>10</process_priority>
    <synchronization>
      <enabled>yes</enabled>
      <interval>10m</interval>
      <max_eps>10</max_eps>
    </synchronization>

    <!-- DIRECTORIES TO MONITOR (Targeted, non-recursive home scans) -->
    <directories check_all="yes" realtime="yes">/etc,/usr/bin,/usr/sbin</directories>
    <directories check_all="yes" realtime="yes">/root</directories>
    <directories check_all="yes" realtime="no">/home</directories>
    <!-- Web roots and cron spools, in real time: a dropped web shell or cron job raises an alert at once
         (manager rules 100933-100935, nixguard_ar_rules.xml). Folders that do not exist are skipped by the agent. -->
    <directories check_all="yes" realtime="yes">/var/www,/srv/www,/srv/http,/usr/share/nginx/html</directories>
    <directories check_all="yes" realtime="yes">/var/spool/cron</directories>

    <!-- CRITICAL SYSTEM VOLATILE DIRECTORIES TO IGNORE -->
    <ignore>/proc</ignore>
    <ignore>/sys</ignore>
    <ignore>/dev</ignore>
    <ignore>/run</ignore>
    <ignore>/var/run</ignore>
    <ignore>/var/log</ignore>
    <ignore>/var/tmp</ignore>
    <ignore>/tmp</ignore>

    <!-- COMMON RECURSION LOOPS & NOISY CONTAINERS -->
    <ignore type="sregex">/node_modules/|/node_modules$</ignore>
    <ignore type="sregex">^/var/lib/docker</ignore>
    <ignore type="sregex">^/var/lib/containerd</ignore>
    <!-- "sregex" knows only ^ $ and |. A backslash is a letter to it: "\.git" never matched anything.
         Only storage that nothing runs from. Git hooks and settings and the rest of .cache stay watched. -->
    <ignore type="sregex">/.git/objects/|/.git/logs/|/.git/refs/|/.local/share/Trash/</ignore>
    <ignore type="sregex">/.cache/google-chrome/|/.cache/chromium/|/.cache/microsoft-edge/|/.cache/BraveSoftware/|/.cache/mozilla/|/.cache/thumbnails/|/.cache/fontconfig/|/.cache/mesa_shader_cache/|/.cache/mesa_shader_cache_db/|/.npm/_cacache/</ignore>
    <ignore>/root/.wget-hsts</ignore>

    <!-- PREVENT MEMORY CHURNING ON LARGE SYSTEM BINARIES -->
    <nodiff>/bin</nodiff>
    <nodiff>/sbin</nodiff>
    <nodiff>/usr/bin</nodiff>
    <nodiff>/usr/sbin</nodiff>
  </syscheck>
EOF

    # Insert the clean block before </ossec_config>
    sudo sed -i "/<\/ossec_config>/e cat '$block'" "$conf"
    rm -f "$block"
    echo "Syscheck configuration completely hardened and rewritten."
}

# Before the old agent goes, so a machine without a connection keeps the agent it has.
download_agent() {
    local pkg url
    case "$distro" in
        debian|ubuntu|kali)
            pkg="wazuh-agent_4.9.1-1_${arch}.deb"; url="https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/$pkg" ;;
        centos|rhel|fedora|amzn)
            pkg="wazuh-agent-4.9.1-1.${pkg_arch}.rpm"; url="https://packages.wazuh.com/4.x/yum/$pkg" ;;
        *) echo "Error: Unsupported distribution: $distro" >&2; exit 1 ;;
    esac
    AGENT_PKG=$(mktemp -d)/$pkg
    if ! patient wget -q --tries=1 --timeout=30 -O "$AGENT_PKG" "$url"; then
        echo "ERROR: could not download the agent from packages.wazuh.com. The agent that was here, if any, is untouched." >&2
        echo "Check the internet connection, then run the same command again." >&2
        exit 1
    fi
}

install_wazuh_agent() {
    echo "Target Private Cloud SOC IP: $MANAGER_IP"
    echo "Agent Name: $AGENT_NAME"

    # STEP 1: INSTALL AGENT
    if [ "${AGENT_PKG##*.}" = deb ]; then
        sudo WAZUH_MANAGER="$MANAGER_IP" WAZUH_AGENT_NAME="$AGENT_NAME" WAZUH_AGENT_GROUP="default" DEBIAN_FRONTEND=noninteractive dpkg -i "$AGENT_PKG"
    else
        sudo WAZUH_MANAGER="$MANAGER_IP" WAZUH_AGENT_NAME="$AGENT_NAME" WAZUH_AGENT_GROUP="default" rpm -ihv "$AGENT_PKG"
    fi
    rm -rf "$(dirname "$AGENT_PKG")"

    fix_auditd
    configure_syscheck_and_enrollment

    # STEP 2: COMPLIANCE ENCRYPTION SCRIPT (LUKS)
    # The NixGuard app passes --requires-encryption when the account's compliance standards require it.
    local requires_encryption=$REQUIRES_ENCRYPTION
    local conf="/var/ossec/etc/ossec.conf"
    if [ "$requires_encryption" = true ]; then
        echo "Compliance standards require endpoint encryption tracking. Installing LUKS monitor..."
        local luksScriptUrl="https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/linux/active-response/luks_check.sh"
        local luksScriptPath="/var/ossec/bin/luks_check.sh"
        
        if fetch "$luksScriptUrl" "$luksScriptPath" 750 "the disk encryption check your compliance standards ask for"; then
            (sudo crontab -l 2>/dev/null | grep -v "luks_check.sh" || true; echo "*/10 * * * * $luksScriptPath >/dev/null 2>&1") | sudo crontab -
            
            if ! sudo grep -q "/var/log/luks_status.log" "$conf"; then
                sudo sed -i "/<\/ossec_config>/i \\\t<localfile>\\n\\t\\t<location>/var/log/luks_status.log</location>\\n\\t\\t<log_format>json</log_format>\\n\\t</localfile>" "$conf"
            fi
        fi
    fi

    # SOC 2: local policy, so it checks this endpoint only.
    if [ "$SOC2" = true ]; then
        if fetch "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/sca/sca_soc2_linux.yml" /var/ossec/ruleset/sca/sca_soc2_linux.yml 640 "the SOC 2 checks"; then
            echo "Installed the NixGuard SOC 2 policy."
        fi
    fi

    # Post-quantum readiness inventory (every Linux endpoint): read-only checks of TLS and SSH key exchange, legacy TLS
    # and RSA host key sizes, shown in NixGuard's PQC readiness panel. Local policy, so its commands may run.
    if fetch "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/sca/sca_pqc_linux.yml" /var/ossec/ruleset/sca/sca_pqc_linux.yml 640 "the post-quantum readiness checks"; then
        echo "Installed the NixGuard post-quantum readiness checks."
    fi

    # STEP 3: ACTIVE RESPONSE SANDBOX SCRIPTS
    local arDir="/var/ossec/active-response/bin"
    local base="https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main"
    sudo mkdir -p "$arDir"

    fetch "$base/linux/active-response/remove-threat.sh" "$arDir/remove-threat.sh" 750 "removing malware NixGuard finds" || true

    fetch "$base/linux/active-response/nixguard-remediate.sh" "$arDir/nixguard-remediate.sh" 750 "blocking an attacker's address" || true

    # Removes a NixGuard IP block (run from the NixGuard app's Unblock).
    fetch "$base/linux/active-response/nixguard-unblock-ip.sh" "$arDir/nixguard-unblock-ip.sh" 750 "unblocking an address" || true

    # Applies or undoes one named endpoint hardening fix (run from the NixGuard app's Hardening).
    fetch "$base/linux/active-response/nixguard-harden.sh" "$arDir/nixguard-harden.sh" 750 "the fixes in the NixGuard app's Hardening view" || true

    # Upgrades one package and, when asked to heal, repairs why an upgrade failed (run from the NixGuard app).
    fetch "$base/linux/active-response/nixguard-patch.sh" "$arDir/nixguard-patch.sh" 750 "installing security updates from the NixGuard app" || true

    # Runs one harmless attack drill so NixGuard can check what it detects (run from the NixGuard app's Drills).
    fetch "$base/linux/active-response/nixguard-drill.sh" "$arDir/nixguard-drill.sh" 750 "the attack drills" || true

    # Cuts this host off the network except for its manager, and releases it again (run from the NixGuard app).
    local script
    for script in nixguard-release-host.sh nixguard-isolate-host.sh; do
        fetch "$base/linux/active-response/$script" "$arDir/$script" 750 "isolating this machine when it is hacked, and ending that" || true
    done

    # STEP 4: SERVICE RESTART & HEALTH CHECK
    sudo systemctl daemon-reload
    sudo systemctl enable wazuh-agent
    sudo systemctl restart wazuh-agent

    echo "Verifying Wazuh Agent daemon status..."
    if systemctl is-active --quiet wazuh-agent; then
        echo "SUCCESS: NixGuard Wazuh Agent is running and connected to $MANAGER_IP."
    else
        echo "WARNING: wazuh-agent installed but not active. Inspect with: journalctl -u wazuh-agent -n 20" >&2
    fi
}

# Main Execution
detect_distro_arch
release_if_isolated # before the first download, which an isolated host could not make
install_bootstrap_dependencies
download_agent
uninstall_wazuh_agent
install_wazuh_agent
say_missed
