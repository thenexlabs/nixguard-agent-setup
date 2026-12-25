#!/bin/bash

# Function to detect the distribution and architecture
detect_distro_arch() {
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        distro=$ID
    else
        echo "Cannot detect distribution."
        exit 1
    fi

    arch=$(uname -m)
    if [ "$arch" == "x86_64" ]; then
        arch="amd64"
    elif [ "$arch" == "aarch64" ]; then
        arch="aarch64"
    else
        echo "Unsupported architecture: $arch"
        exit 1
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

# Function to uninstall Wazuh agent
uninstall_wazuh_agent() {
    if [ "$distro" == "debian" ] || [ "$distro" == "ubuntu" ] || [ "$distro" == "kali" ]; then
        if systemctl list-units --full --all | grep -Fq 'wazuh-agent'; then
            sudo systemctl stop wazuh-agent
            sudo dpkg -r wazuh-agent
        else
            echo "wazuh-agent is not installed"
        fi
    elif [ "$distro" == "centos" ] || [ "$distro" == "rhel" ] || [ "$distro" == "fedora" ] || [ "$distro" == "amzn" ]; then
        if systemctl list-units --full --all | grep -Fq 'wazuh-agent'; then
            sudo systemctl stop wazuh-agent
            sudo rpm -e wazuh-agent
        else
            echo "wazuh-agent is not installed"
        fi
    else
        echo "Unsupported distribution: $distro"
        exit 1
    fi
}

detect_distro_arch
release_if_isolated
uninstall_wazuh_agent

