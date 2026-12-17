#!/usr/bin/env python3
# Wazuh Active Response script: checks, or turns back on, BitLocker protection of this Windows endpoint's system drive.
# NixGuard runs it as "!nixguard-encryption.exe" with extra_args [<op>, <run id>], op "check" or "resume", for the
# alert "BitLocker protection is OFF" once an owner approves the fix plan.
#
# It acts only on the system drive (%SystemDrive%, which must look like "C:"). Nothing from the input reaches a command
# but the op word, checked against a fixed list. It never starts encrypting or decrypting a drive, never turns protection
# off, and never turns it on for a drive that has no recovery password (that could lock the owner out of the disk).
# It never reads, prints or logs a recovery key: only whether one exists.
#
# The encryption state is read the way bitlocker_check.ps1 reads it: the BitLocker PowerShell module, or, where that is
# missing (Windows Home "Device encryption"), the Win32_EncryptableVolume WMI class.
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
DRIVE_RE = re.compile(r"[A-Z]:")
OPS = ("check", "resume")
PROTECTIONS = {"On": "on", "Off": "off"}
VOLUMES = ("FullyDecrypted", "FullyEncrypted", "EncryptionInProgress", "DecryptionInProgress", "EncryptionPaused",
           "DecryptionPaused")
DRIVE_ENV = "NIXGUARD_AR_DRIVE"

# Prints one JSON object for the drive in $env:NIXGUARD_AR_DRIVE: source, protection, volume and recovery_password
# (true, false, or null when it could not be read). One statement per line, each ending in ";", joined into one line
# below, so the -Command argument holds no newline and no double quote. The key protectors' types are read, never
# their values.
PS_SCRIPT = " ".join(line.strip() for line in r"""
$ErrorActionPreference = 'Stop';
$ProgressPreference = 'SilentlyContinue';
$d = $env:NIXGUARD_AR_DRIVE;
if ($d -cnotmatch '^[A-Z]:$') { throw 'bad drive' };
$conversionNames = @{ 0 = 'FullyDecrypted'; 1 = 'FullyEncrypted'; 2 = 'EncryptionInProgress'; 3 = 'DecryptionInProgress'; 4 = 'EncryptionPaused'; 5 = 'DecryptionPaused' };
$protectionNames = @{ 0 = 'Off'; 1 = 'On'; 2 = 'Unknown' };
$r = $null;
if (Get-Module -ListAvailable -Name BitLocker) {
  $v = Get-BitLockerVolume -MountPoint $d -ErrorAction SilentlyContinue;
  if ($v) {
    $types = @($v.KeyProtector | ForEach-Object { $_.KeyProtectorType.ToString() });
    $r = [ordered]@{ source = 'bitlocker_module'; protection = $v.ProtectionStatus.ToString(); volume = $v.VolumeStatus.ToString(); recovery_password = ($types -contains 'RecoveryPassword') };
  };
};
if (-not $r) {
  $w = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter -eq $d } | Select-Object -First 1;
  if ($w) {
    $c = Invoke-CimMethod -InputObject $w -MethodName GetConversionStatus -ErrorAction SilentlyContinue;
    $p = Invoke-CimMethod -InputObject $w -MethodName GetProtectionStatus -ErrorAction SilentlyContinue;
    $k = Invoke-CimMethod -InputObject $w -MethodName GetKeyProtectors -Arguments @{ KeyProtectorType = [uint32]3 } -ErrorAction SilentlyContinue;
    $volume = if ($c -and $c.ReturnValue -eq 0 -and $conversionNames.ContainsKey([int]$c.ConversionStatus)) { $conversionNames[[int]$c.ConversionStatus] } else { 'Unknown' };
    $protectionCode = if ($p -and $p.ReturnValue -eq 0) { $p.ProtectionStatus } else { $w.ProtectionStatus };
    $protection = if ($null -ne $protectionCode -and $protectionNames.ContainsKey([int]$protectionCode)) { $protectionNames[[int]$protectionCode] } else { 'Unknown' };
    $recovery = if ($k -and $k.ReturnValue -eq 0) { @($k.VolumeKeyProtectorID | Where-Object { $_ }).Count -gt 0 } else { $null };
    $r = [ordered]@{ source = 'wmi'; protection = $protection; volume = $volume; recovery_password = $recovery };
  };
};
if (-not $r) { $r = [ordered]@{ source = 'none'; protection = 'Unknown'; volume = 'Unknown'; recovery_password = $null } };
$r | ConvertTo-Json -Compress;
""".strip().splitlines())


def log_msg(msg):
    try:
        with open(LOG_FILE, "a") as f:
            f.write(f"nixguard-encryption: {msg}\n")
    except:
        pass


def volume_word(volume):
    """FullyEncrypted -> fully-encrypted; anything not on the known list -> unknown."""
    return re.sub(r"(?<!^)(?=[A-Z])", "-", volume).lower() if volume in VOLUMES else "unknown"


def emit_result(target, run_id, result, reason, drive="", state=None):
    """Same line shape as nixguard-unblock-ip (Wazuh's ar_log_json decoder), plus the drive's state."""
    state = state or {}
    recovery = state.get("recovery_password")
    nixguard = {"action": "encryption", "target": target, "run": run_id, "result": result, "reason": reason,
                "protection": PROTECTIONS.get(state.get("protection"), "unknown"),
                "volume": volume_word(state.get("volume")),
                "recovery_key": "present" if recovery is True else "missing" if recovery is False else "unknown",
                "drive": drive}
    line = json.dumps({"version": 1, "command": "add", "parameters": {"program": "nixguard-encryption"},
                       "nixguard": nixguard}, separators=(",", ":"))
    try:
        with open(LOG_FILE, "a") as f:
            f.write(f"{time.strftime('%Y/%m/%d %H:%M:%S')} active-response/bin/nixguard-encryption: {line}\n")
    except:
        pass


def system_program(*parts):
    """A program in the 64-bit System32, also from a 32-bit build (where System32 is redirected and has no manage-bde)."""
    root = os.environ.get("SystemRoot", "")
    if not re.fullmatch(r"[A-Z]:\\[A-Za-z0-9_]+", root):
        root = r"C:\Windows"
    sysnative = ntpath.join(root, "Sysnative")
    base = sysnative if os.path.isdir(sysnative) else ntpath.join(root, "System32")
    return ntpath.join(base, *parts)


def read_state(drive):
    """The drive's state as a dict, or None when it could not be read."""
    env = dict(os.environ)
    env[DRIVE_ENV] = drive
    argv = [system_program("WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive",
            "-ExecutionPolicy", "Bypass", "-Command", PS_SCRIPT]
    try:
        proc = subprocess.run(argv, capture_output=True, env=env, timeout=120)
    except Exception as e:
        log_msg(f"Error: could not run PowerShell: {e.__class__.__name__}")
        return None
    if proc.returncode != 0:
        log_msg(f"Error: reading the encryption state failed (PowerShell exit {proc.returncode}).")
        return None
    out = proc.stdout.decode("utf-8", "replace") if isinstance(proc.stdout, bytes) else (proc.stdout or "")
    lines = [l.strip() for l in out.splitlines() if l.strip()]
    try:
        state = json.loads(lines[-1])
    except (IndexError, ValueError):
        log_msg("Error: the encryption state could not be parsed.")
        return None
    if not isinstance(state, dict) or state.get("source") not in ("bitlocker_module", "wmi", "none"):
        log_msg("Error: the encryption state had an unexpected shape.")
        return None
    rp = state.get("recovery_password")
    return {"source": state["source"],
            "protection": state.get("protection") if state.get("protection") in PROTECTIONS else "Unknown",
            "volume": state.get("volume") if state.get("volume") in VOLUMES else "Unknown",
            "recovery_password": rp if isinstance(rp, bool) else None}


def describe(state):
    return f"protection {state['protection']}, volume {state['volume']}, recovery password {state['recovery_password']} (via {state['source']})"


def check(op, run_id, drive, state):
    volume, protection = state["volume"], state["protection"]
    if state["source"] == "none":
        return emit_result(op, run_id, "failure", "no-encryption-support", drive, state)
    if volume in ("EncryptionInProgress", "EncryptionPaused"):
        return emit_result(op, run_id, "failure", "encrypting", drive, state)
    if volume == "FullyEncrypted":
        if protection == "On":
            if state["recovery_password"] is True:
                return emit_result(op, run_id, "success", "protected", drive, state)
            return emit_result(op, run_id, "failure", "no-recovery-key", drive, state)
        if protection == "Off":
            return emit_result(op, run_id, "failure", "protection-off", drive, state)
        return emit_result(op, run_id, "failure", "error", drive, state)
    if volume in ("FullyDecrypted", "DecryptionInProgress", "DecryptionPaused"):
        return emit_result(op, run_id, "failure", "not-encrypted", drive, state)
    return emit_result(op, run_id, "failure", "error", drive, state)


def resume(op, run_id, drive, state):
    if state["source"] == "none":
        return emit_result(op, run_id, "failure", "no-encryption-support", drive, state)
    if state["protection"] == "On":
        return emit_result(op, run_id, "success", "already-on", drive, state)
    if state["volume"] != "FullyEncrypted":
        log_msg(f"Refused: {drive} is not fully encrypted; this script never starts encrypting a drive.")
        return emit_result(op, run_id, "failure", "not-encrypted", drive, state)
    if state["protection"] != "Off":
        return emit_result(op, run_id, "failure", "error", drive, state)
    if state["recovery_password"] is not True:
        # Turning protection on with no recovery password could lock the owner out if the TPM ever refuses the key.
        log_msg(f"Refused: {drive} has no recovery password protector; protection was left off.")
        return emit_result(op, run_id, "failure", "no-recovery-key", drive, state)
    log_msg(f"Action: turning BitLocker protection back on for {drive} (manage-bde -protectors -enable).")
    try:
        proc = subprocess.run([system_program("manage-bde.exe"), "-protectors", "-enable", drive], capture_output=True, timeout=120)
        log_msg(f"manage-bde exited {proc.returncode}.")
    except Exception as e:
        log_msg(f"Error: could not run manage-bde: {e.__class__.__name__}")
    after = read_state(drive)
    if after is None:
        return emit_result(op, run_id, "failure", "error", drive, state)
    log_msg(f"State after: {describe(after)}.")
    if after["protection"] == "On":
        return emit_result(op, run_id, "success", "resumed", drive, after)
    return emit_result(op, run_id, "failure", "not-in-effect", drive, after)


def main():
    op, run_id, drive = "", "", ""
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
            log_msg("Error: Refused operation (not check or resume). Exiting.")
            emit_result("", run_id, "failure", "invalid-operation")
            return
        op = raw_op
        raw_drive = os.environ.get("SystemDrive", "")
        if not DRIVE_RE.fullmatch(raw_drive):
            log_msg("Error: %SystemDrive% is not a drive letter. Exiting.")
            emit_result(op, run_id, "failure", "error")
            return
        drive = raw_drive
        state = read_state(drive)
        if state is None:
            emit_result(op, run_id, "failure", "error", drive)
            return
        log_msg(f"{op} {drive}: {describe(state)}.")
        (check if op == "check" else resume)(op, run_id, drive, state)
    except Exception as e:
        log_msg(f"Fatal error during execution: {e.__class__.__name__}")
        emit_result(op, run_id, "failure", "error", drive)


if __name__ == "__main__":
    main()
