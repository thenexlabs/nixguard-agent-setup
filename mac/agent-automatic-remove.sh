#!/bin/bash

# Function to detect the architecture
detect_arch() {
    arch=$(uname -m)
    if [ "$arch" == "x86_64" ]; then
        arch="intel"
    elif [ "$arch" == "arm64" ]; then
        arch="arm64"
    else
        echo "Unsupported architecture: $arch"
        exit 1
    fi
}

# An isolated Mac (nixguard-isolate-host.sh) must be released before its agent goes: afterwards nobody could tell it to.
# Its own timer would still release it at the end of its time. Says nothing on a Mac that is not isolated.
release_if_isolated() {
    local script
    for script in /var/db/nixguard-isolate/nixguard-release-host.sh /Library/Ossec/active-response/bin/nixguard-release-host.sh; do
        sudo test -f "$script" || continue
        if ! sudo bash "$script" --if-isolated; then
            echo "ERROR: this machine is isolated by NixGuard and could not be released; the agent was not removed." >&2
            echo "Try: sudo bash $script --local" >&2
            exit 1
        fi
        return 0
    done
}

# Function to uninstall NixGuard agent
uninstall_wazuh_agent() {
    echo "Stopping NixGuard agent..."
    if sudo /Library/Ossec/bin/wazuh-control stop; then
        echo "NixGuard agent stopped successfully."
    else
        echo "Failed to stop NixGuard agent."
    fi

    echo "Removing NixGuard agent package..."
    if sudo pkgutil --forget com.wazuh.agent; then
        echo "NixGuard agent package removed successfully."
    else
        echo "Failed to remove NixGuard agent package."
    fi

    echo "Cleaning up files..."
    sudo rm -rf /Library/Ossec
    sudo rm -f /usr/local/bin/agent-auth
    sudo rm -f /usr/local/bin/wazuh-control
    sudo rm -f /tmp/wazuh_envs

    echo "Cleanup completed."
}

# Main script execution
detect_arch
release_if_isolated
uninstall_wazuh_agent

echo "NixGuard agent removed successfully."
