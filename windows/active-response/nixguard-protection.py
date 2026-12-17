#!/usr/bin/env python3
# Wazuh Active Response script: checks, or turns back on, Microsoft Defender real-time protection and Windows Firewall
# on this Windows endpoint. NixGuard runs it as "!nixguard-protection.exe" with extra_args [<op>, <run id>], op "check",
# "defender-on" or "firewall-on", for the alerts "Defender real-time protection was turned off" and "Windows Firewall was
# turned off" once an owner approves the fix plan.
#
# Nothing from the input reaches a command but the op word, checked against a fixed list; every command is a fixed
# string. It never turns anything off: the only changes it can make are Set-MpPreference -DisableRealtimeMonitoring
# $false and Set-NetFirewallProfile -Enabled True. It leaves the setting alone, and says why, when Windows would not
# keep the change or when turning it on could break something the owner chose: Defender is passive because another
# antivirus is the active one, tamper protection blocks the change, a group policy or MDM policy turns it off, or
# another firewall product is registered with Windows Security Center.
import json
import ntpath
import os
import re
import subprocess
import sys
import time

# Wazuh Active Response log file for Windows
LOG_FILE = r"C:\Program Files (x86)\ossec-agent\active-response\active-responses.log"

RUN_ID_RE = re.compile(r"ngr-[a-f0-9]{16,32}")
OPS = ("check", "defender-on", "firewall-on")
PROFILES = ("domain", "private", "public")
# Get-MpComputerStatus AMRunningMode values. Passive: another antivirus is registered as the active one, or Defender
# for Endpoint runs in EDR block mode; Windows keeps real-time protection off then, by design.
MODES = {"Normal": "active", "Passive Mode": "passive", "SxS Passive Mode": "passive", "EDR Block Mode": "passive",
         "Not running": "not-running"}

# Prints one JSON object with the protection state. One statement per line, each ending in ";", joined into one line
# below, so the -Command argument holds no newline and no double quote. It only reads; nothing here changes a setting.
#   rtp, mode, tamper, av_enabled: Get-MpComputerStatus (null when Defender cannot be read)
#   defender_policy: a group policy (DisableAntiSpyware, DisableRealtimeMonitoring) or an MDM policy
#     (AllowRealtimeMonitoring 0) turns Defender or its real-time protection off
#   fw_<profile>: whether that profile is on as Windows applies it (ActiveStore: local settings plus group policy)
#   fw_policy_<profile>: a group policy turns that profile off (EnableFirewall 0)
#   other_av, other_fw: an antivirus or firewall product other than Microsoft's is registered with Windows Security
#     Center (null where there is no Security Center, as on Windows Server)
PS_STATE = " ".join(line.strip() for line in r"""
$ErrorActionPreference = 'Stop';
$ProgressPreference = 'SilentlyContinue';
$r = [ordered]@{ rtp = $null; mode = $null; tamper = $null; av_enabled = $null; defender_policy = $false; fw_domain = $null; fw_private = $null; fw_public = $null; fw_policy_domain = $false; fw_policy_private = $false; fw_policy_public = $false; other_av = $null; other_fw = $null };
function Get-NgPolicy($path, $name) { try { (Get-ItemProperty -Path $path -Name $name -ErrorAction Stop).$name } catch { $null } };
try { $s = Get-MpComputerStatus; $r.rtp = [bool]$s.RealTimeProtectionEnabled; $r.mode = [string]$s.AMRunningMode; $r.av_enabled = [bool]$s.AntivirusEnabled; if ($null -ne $s.IsTamperProtected) { $r.tamper = [bool]$s.IsTamperProtected } } catch { };
$dp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender';
if ((Get-NgPolicy $dp 'DisableAntiSpyware') -eq 1 -or (Get-NgPolicy ($dp + '\Real-Time Protection') 'DisableRealtimeMonitoring') -eq 1 -or (Get-NgPolicy 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Defender' 'AllowRealtimeMonitoring') -eq 0) { $r.defender_policy = $true };
foreach ($p in @('Domain', 'Private', 'Public')) { if ((Get-NgPolicy ('HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\' + $p + 'Profile') 'EnableFirewall') -eq 0) { $r[('fw_policy_' + $p.ToLower())] = $true } };
try { foreach ($f in @(Get-NetFirewallProfile -PolicyStore ActiveStore)) { $r[('fw_' + ([string]$f.Name).ToLower())] = ([string]$f.Enabled -eq 'True') } } catch { };
try { $r.other_av = (@(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct | Where-Object { $_.displayName -notmatch 'Windows Defender|Microsoft Defender' }).Count -gt 0) } catch { };
try { $r.other_fw = (@(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName FirewallProduct | Where-Object { $_.displayName -notmatch 'Windows Defender|Windows Firewall|Microsoft Defender' }).Count -gt 0) } catch { };
$r | ConvertTo-Json -Compress;
""".strip().splitlines())

# The only two changes this script makes. Both turn protection on; neither takes input.
PS_DEFENDER_ON = "$ErrorActionPreference = 'Stop'; Set-MpPreference -DisableRealtimeMonitoring $false"
PS_FIREWALL_ON = "$ErrorActionPreference = 'Stop'; Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True"

BOOL_KEYS = ("rtp", "tamper", "av_enabled", "other_av", "other_fw") + tuple(f"fw_{p}" for p in PROFILES)
FLAG_KEYS = ("defender_policy",) + tuple(f"fw_policy_{p}" for p in PROFILES)


def log_msg(msg):
    try:
        with open(LOG_FILE, "a") as f:
            f.write(f"nixguard-protection: {msg}\n")
    except:
        pass


def on_off(value):
    return "on" if value is True else "off" if value is False else "unknown"


def yes_no(value):
    return "yes" if value is True else "no" if value is False else "unknown"


def firewall_word(state):
    values = [state[f"fw_{p}"] for p in PROFILES]
    if None in values:
        return "unknown"
    return "on" if all(values) else "off" if not any(values) else "partial"


def emit_result(target, run_id, result, reason, state=None):
    """Same line shape as nixguard-unblock-ip (Wazuh's ar_log_json decoder), plus the protection state."""
    state = state or {}
    nixguard = {"action": "protection", "target": target, "run": run_id, "result": result, "reason": reason,
                "defender": on_off(state.get("rtp")),
                "defender_mode": MODES.get(state.get("mode"), "unknown"),
                "tamper_protection": on_off(state.get("tamper")),
                "defender_policy": yes_no(state.get("defender_policy")) if state else "unknown",
                "other_antivirus": yes_no(state.get("other_av")),
                "firewall": firewall_word(state) if state else "unknown",
                "firewall_off": ",".join(p for p in PROFILES if state.get(f"fw_{p}") is False),
                "firewall_policy": yes_no(any(state.get(f"fw_policy_{p}") for p in PROFILES)) if state else "unknown",
                "other_firewall": yes_no(state.get("other_fw"))}
    line = json.dumps({"version": 1, "command": "add", "parameters": {"program": "nixguard-protection"},
                       "nixguard": nixguard}, separators=(",", ":"))
    try:
        with open(LOG_FILE, "a") as f:
            f.write(f"{time.strftime('%Y/%m/%d %H:%M:%S')} active-response/bin/nixguard-protection: {line}\n")
    except:
        pass


def system_program(*parts):
    """A program in the 64-bit System32, also from a 32-bit build (where System32 is redirected)."""
    root = os.environ.get("SystemRoot", "")
    if not re.fullmatch(r"[A-Z]:\\[A-Za-z0-9_]+", root):
        root = r"C:\Windows"
    sysnative = ntpath.join(root, "Sysnative")
    base = sysnative if os.path.isdir(sysnative) else ntpath.join(root, "System32")
    return ntpath.join(base, *parts)


def powershell(command):
    argv = [system_program("WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive",
            "-ExecutionPolicy", "Bypass", "-Command", command]
    return subprocess.run(argv, capture_output=True, timeout=120)


def read_state():
    """The protection state as a dict, or None when it could not be read at all."""
    try:
        proc = powershell(PS_STATE)
    except Exception as e:
        log_msg(f"Error: could not run PowerShell: {e.__class__.__name__}")
        return None
    if proc.returncode != 0:
        log_msg(f"Error: reading the protection state failed (PowerShell exit {proc.returncode}).")
        return None
    out = proc.stdout.decode("utf-8", "replace") if isinstance(proc.stdout, bytes) else (proc.stdout or "")
    lines = [l.strip() for l in out.splitlines() if l.strip()]
    try:
        raw = json.loads(lines[-1])
    except (IndexError, ValueError):
        log_msg("Error: the protection state could not be parsed.")
        return None
    if not isinstance(raw, dict):
        log_msg("Error: the protection state had an unexpected shape.")
        return None
    state = {k: raw.get(k) if isinstance(raw.get(k), bool) else None for k in BOOL_KEYS}
    state.update({k: raw.get(k) is True for k in FLAG_KEYS})
    state["mode"] = raw.get("mode") if raw.get("mode") in MODES else None
    return state


def describe(state):
    return (f"defender {on_off(state['rtp'])} ({MODES.get(state['mode'], 'unknown')}, tamper protection "
            f"{on_off(state['tamper'])}, policy {yes_no(state['defender_policy'])}, other antivirus "
            f"{yes_no(state['other_av'])}), firewall {firewall_word(state)} "
            f"({', '.join(p + ' ' + on_off(state['fw_' + p]) for p in PROFILES)}; policy off: "
            f"{','.join(p for p in PROFILES if state['fw_policy_' + p]) or 'none'}; other firewall {yes_no(state['other_fw'])})")


def defender_problem(state):
    """None when Defender real-time protection is on, or off by design because another antivirus is active."""
    if state["rtp"] is True:
        return None
    if MODES.get(state["mode"]) == "passive":
        return None if state["other_av"] is True else "defender-passive"
    if state["rtp"] is None:
        return "defender-unavailable"
    return "defender-off"


def firewall_problem(state):
    values = [state[f"fw_{p}"] for p in PROFILES]
    if all(v is True for v in values):
        return None
    if None in values:
        return "firewall-unavailable"
    return "firewall-off"


def check(op, run_id, state):
    d, f = defender_problem(state), firewall_problem(state)
    if d is None and f is None:
        reason = "protected" if state["rtp"] is True else "other-antivirus"
        return emit_result(op, run_id, "success", reason, state)
    if d == "defender-off" and f == "firewall-off":
        return emit_result(op, run_id, "failure", "defender-and-firewall-off", state)
    return emit_result(op, run_id, "failure", d or f, state)


def change_and_verify(op, run_id, command, is_on, what):
    log_msg(f"Action: turning {what} on.")
    try:
        proc = powershell(command)
        log_msg(f"PowerShell exited {proc.returncode}.")
    except Exception as e:
        log_msg(f"Error: could not run PowerShell: {e.__class__.__name__}")
    after = read_state()
    if after is None:
        return emit_result(op, run_id, "failure", "error")
    log_msg(f"State after: {describe(after)}.")
    if is_on(after):
        return emit_result(op, run_id, "success", "turned-on", after)
    return emit_result(op, run_id, "failure", "not-in-effect", after)


def defender_on(op, run_id, state):
    if state["rtp"] is True:
        return emit_result(op, run_id, "success", "already-on", state)
    if MODES.get(state["mode"]) == "passive":
        log_msg("Refused: Defender is in passive mode (another antivirus is the active one); it was left as it is.")
        return emit_result(op, run_id, "failure", "defender-passive", state)
    if state["rtp"] is None or state["av_enabled"] is False or MODES.get(state["mode"]) == "not-running":
        return emit_result(op, run_id, "failure", "defender-unavailable", state)
    if state["defender_policy"]:
        log_msg("Refused: a group policy or MDM policy turns Defender real-time protection off; change it there.")
        return emit_result(op, run_id, "failure", "managed-by-policy", state)
    if state["tamper"] is True:
        log_msg("Refused: tamper protection blocks this change; turn real-time protection on in Windows Security.")
        return emit_result(op, run_id, "failure", "tamper-protection", state)
    return change_and_verify(op, run_id, PS_DEFENDER_ON, lambda s: s["rtp"] is True, "Defender real-time protection")


def firewall_on(op, run_id, state):
    problem = firewall_problem(state)
    if problem is None:
        return emit_result(op, run_id, "success", "already-on", state)
    if problem == "firewall-unavailable":
        return emit_result(op, run_id, "failure", "firewall-unavailable", state)
    if any(state[f"fw_policy_{p}"] for p in PROFILES if state[f"fw_{p}"] is False):
        log_msg("Refused: a group policy turns a Windows Firewall profile off; change it there.")
        return emit_result(op, run_id, "failure", "managed-by-policy", state)
    if state["other_fw"] is True:
        log_msg("Refused: another firewall product is registered with Windows Security Center; Windows Firewall was left as it is.")
        return emit_result(op, run_id, "failure", "other-firewall", state)
    return change_and_verify(op, run_id, PS_FIREWALL_ON, lambda s: firewall_problem(s) is None, "Windows Firewall")


def main():
    op, run_id = "", ""
    try:
        input_data = sys.stdin.readline()
        if not input_data:
            log_msg("Error: No input received from stdin.")
            return
        log_msg(f"Raw input received: {input_data}")
        extra_args = json.loads(input_data).get("parameters", {}).get("extra_args", []) or []
        raw_run = extra_args[1] if len(extra_args) > 1 else ""
        run_id = raw_run if isinstance(raw_run, str) and RUN_ID_RE.fullmatch(raw_run) else ""
        raw_op = extra_args[0] if extra_args else ""
        if not (isinstance(raw_op, str) and raw_op in OPS):
            log_msg("Error: Refused operation (not check, defender-on or firewall-on). Exiting.")
            emit_result("", run_id, "failure", "invalid-operation")
            return
        op = raw_op
        if sys.platform != "win32":
            log_msg("Error: this script runs only on Windows. Exiting.")
            emit_result(op, run_id, "failure", "not-windows")
            return
        state = read_state()
        if state is None:
            emit_result(op, run_id, "failure", "error")
            return
        log_msg(f"{op}: {describe(state)}.")
        {"check": check, "defender-on": defender_on, "firewall-on": firewall_on}[op](op, run_id, state)
    except Exception as e:
        log_msg(f"Fatal error during execution: {e.__class__.__name__}")
        emit_result(op, run_id, "failure", "error")


if __name__ == "__main__":
    main()
