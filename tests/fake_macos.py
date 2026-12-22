"""Fake macOS commands for the SOC 2 macOS policy (sca/sca_soc2_macos.yml), used by test_sca_policies.py and by
sca-macos-engine.test.py. No Mac is needed.

A Mac is a dict: "<command> <arguments>" -> (exit code, output). The formats are copied from: Wazuh's CIS policies for
macOS (ruleset/sca/darwin), mSCP (usnistgov/macos_security: the rules' checks, and issue 167 for "launchctl
print-disabled"), and published terminal output for sysadminctl. Anything not in the dict answers as macOS does for
something that is not there.
"""
import pathlib
import shlex

MANAGED = "/Library/Managed Preferences/"
LOCAL = "/Library/Preferences/"
DDM = "/var/db/softwareupdate/SoftwareUpdateDDMStatePersistence.plist"
DDM_KEY = "SUCorePersistedStatePolicyFields.SUCoreDDMDeclarationGlobalSettings."
COMMANDS = ("sw_vers", "fdesetup", "socketfilterfw", "defaults", "spctl", "csrutil", "plutil", "launchctl", "dscl",
            "sysadminctl", "systemsetup", "stat", "id", "sudo", "date")
LAUNCHD_OFF = "\n".join(["disabled services = {"] + [f'\t"{s}" => {w}' for s, w in (
    ("com.apple.atrun", "disabled"), ("com.apple.AEServer", "disabled"), ("com.apple.screensharing", "disabled"),
    ("com.openssh.sshd", "disabled"), ("com.apple.mdmclient.daemon.runatboot", "enabled"))] + ["}"])


def ddm(key):
    return f"plutil -extract {DDM_KEY}{key} raw -o - {DDM}"


def pref(domain, key, managed=False):
    return f"defaults read {MANAGED if managed else LOCAL}{domain} {key}"


SOFTWARE_UPDATE = ("AutomaticCheckEnabled", "AutomaticDownload", "ConfigDataInstall", "CriticalUpdateInstall")

# Everything passes. No Software Update, guest or automatic-login preference is set: a new Mac's secure defaults.
GOOD = {
    "sw_vers": (0, "ProductName:\t\tmacOS\nProductVersion:\t\t26.7.4\nBuildVersion:\t\t25H100"),
    "sw_vers -productVersion": (0, "26.7.4"),
    "fdesetup status": (0, "FileVault is On."),
    "socketfilterfw --getglobalstate": (0, "Firewall is enabled. (State = 1)"),
    "spctl --status": (0, "assessments enabled"),
    "csrutil status": (0, "System Integrity Protection status: enabled."),
    "launchctl print-disabled system": (0, LAUNCHD_OFF),
    "sysadminctl -screenLock status": (0, "2026-12-21 10:00:00.524 sysadminctl[45327:844298] screenLock delay is immediate"),
    "sysadminctl -guestAccount status": (0, "2026-12-21 10:00:00.524 sysadminctl[45327:844298] Guest account disabled."),
    "systemsetup -getusingnetworktime": (0, "Network Time: On"),
    "stat -f %Su /dev/console": (0, "jane"),
    "id -u jane": (0, "501"),
    "date +%y": (0, "26"),
    "date +%m": (0, "12"),
}
# Everything fails.
BAD = {
    **GOOD,
    "sw_vers": (0, "ProductName:\t\tmacOS\nProductVersion:\t\t13.7.8\nBuildVersion:\t\t22H730"),
    "sw_vers -productVersion": (0, "13.7.8"),
    "fdesetup status": (0, "FileVault is Off."),
    "socketfilterfw --getglobalstate": (0, "Firewall is disabled. (State = 0)"),
    "spctl --status": (1, "assessments disabled"),
    "csrutil status": (0, "System Integrity Protection status: disabled."),
    **{pref("com.apple.SoftwareUpdate", k): (0, "0") for k in SOFTWARE_UPDATE},
    "launchctl print-disabled system": (0, LAUNCHD_OFF.replace("=> disabled", "=> enabled")),
    "launchctl print system/com.openssh.sshd": (0, "system/com.openssh.sshd = {\n\tactive count = 0\n}"),
    "sysadminctl -screenLock status": (0, "2026-12-21 10:00:00.524 sysadminctl[45327:844298] screenLock is off"),
    pref("com.apple.loginwindow", "autoLoginUser"): (0, "jane"),
    pref("com.apple.loginwindow", "GuestEnabled"): (0, "1"),
    "sysadminctl -guestAccount status": (0, "2026-12-21 10:00:00.524 sysadminctl[45327:844298] Guest account enabled."),
    "systemsetup -getusingnetworktime": (0, "Network Time: Off"),
}

# What each command says about something the dict does not name.
MISSING = {
    "defaults": """echo "2026-12-21 10:00:00.524 defaults[45327:844298]
The domain/default pair of ($2, $3) does not exist" >&2; exit 1""",
    "launchctl": """[ "$1" = asuser ] && { shift 2; exec "$@"; }
echo "Could not find service \\"${2#system/}\\" in domain for system" >&2; exit 113""",
    "dscl": """echo '<dscl_cmd> DS Error: -14136 (eDSRecordNotFound)' >&2; exit 56""",
    "sudo": """[ "$1 $2" = "-n -u" ] && { shift 3; exec "$@"; }; exit 1""",
    # Linux has these too: anything else goes to the real one, which the container test keeps next to the fake.
    **{c: f"""[ -x "$0.real" ] && exec "$0.real" "$@"; echo "fake {c}: $*" >&2; exit 1""" for c in ("stat", "id", "date")},
}


def write_fakes(mac, directory, commands=COMMANDS):
    """Writes one shell script per command into directory."""
    directory = pathlib.Path(directory)
    for name in commands:
        lines = ["#!/bin/sh", 'case "$*" in']
        for key, (code, output) in mac.items():
            command, _, arguments = key.partition(" ")
            if command == name:
                lines.append(f"{shlex.quote(arguments)}) printf '%s\\n' {shlex.quote(output)}; exit {code};;")
        lines += ["esac", MISSING.get(name, f"echo 'fake {name}: no answer for this' >&2; exit 1")]
        (directory / name).write_text("\n".join(lines) + "\n")
        (directory / name).chmod(0o755)
