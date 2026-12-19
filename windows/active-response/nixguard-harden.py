#!/usr/bin/env python3
# Wazuh Active Response launcher: NixGuard runs it as "!nixguard-harden.exe" with extra_args [apply|undo, <fix id>,
# <run id>] (Windows agents run .exe programs; the setup and update scripts build this file into one). It checks the
# three words and starts nixguard-harden.ps1 from the same folder, which does the work and writes the result line
# (windows/active-response/nixguard-harden.ps1 explains the fixes). The script checks the words again itself.
#
# Nothing from the input reaches a command but those three words, each matched against a fixed pattern first, passed
# as separate arguments (never through a shell). This launcher writes a result line itself only when the script cannot
# run at all: it is missing (an endpoint with an older update) or did not finish in time.
import json
import ntpath
import os
import re
import subprocess
import sys
import time

LOG_FILE = r"C:\Program Files (x86)\ossec-agent\active-response\active-responses.log"
OPS = ("apply", "undo")
FIX_RE = re.compile(r"[a-z][a-z0-9-]{1,40}")
RUN_ID_RE = re.compile(r"ngr-[a-f0-9]{16,32}")
TIMEOUT_S = 150


def log_msg(msg):
    try:
        with open(LOG_FILE, "a") as f:
            f.write(f"{time.strftime('%Y/%m/%d %H:%M:%S')} nixguard-harden: {msg}\n")
    except Exception:
        pass


def emit_result(op, fix, run_id, result, reason):
    """Same line as the script's own (action harden or unharden, target the fix id)."""
    undo = op == "undo"
    line = json.dumps({"version": 1, "command": "delete" if undo else "add", "parameters": {"program": "nixguard-harden"},
                       "nixguard": {"action": "unharden" if undo else "harden", "target": fix, "run": run_id,
                                    "result": result, "reason": reason}}, separators=(",", ":"))
    try:
        with open(LOG_FILE, "a") as f:
            f.write(f"{time.strftime('%Y/%m/%d %H:%M:%S')} active-response/bin/nixguard-harden: {line}\n")
    except Exception:
        pass


def system_program(*parts):
    """A program in the 64-bit System32, also from a 32-bit build (where System32 is redirected)."""
    root = os.environ.get("SystemRoot", "")
    if not re.fullmatch(r"[A-Z]:\\[A-Za-z0-9_]+", root):
        root = r"C:\Windows"
    sysnative = ntpath.join(root, "Sysnative")
    base = sysnative if os.path.isdir(sysnative) else ntpath.join(root, "System32")
    return ntpath.join(base, *parts)


def script_path():
    """nixguard-harden.ps1 next to this program (sys.executable is the .exe in a PyInstaller build)."""
    here = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__))
    return os.path.join(here, "nixguard-harden.ps1")


def main(stdin=sys.stdin):
    try:
        args = json.loads(stdin.readline()).get("parameters", {}).get("extra_args", [])
    except Exception:
        args = []
    if not isinstance(args, list):
        args = []
    words = [a if isinstance(a, str) else "" for a in (args + ["", "", ""])[:3]]
    op, fix, run_id = words
    run_id = run_id if RUN_ID_RE.fullmatch(run_id) else ""
    if op not in OPS:
        log_msg("Error: refused operation.")
        emit_result("", "", run_id, "failure", "invalid-operation")
        return 1
    if not FIX_RE.fullmatch(fix):
        log_msg("Error: refused fix (not one NixGuard knows).")
        emit_result(op, "", run_id, "failure", "unknown-fix")
        return 1
    script = script_path()
    if not os.path.isfile(script):
        # An endpoint that has the launcher but not the script: the update script brings both.
        log_msg("Error: nixguard-harden.ps1 is missing; run update-active-response.ps1.")
        emit_result(op, fix, run_id, "failure", "unknown-fix")
        return 1
    argv = [system_program("WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive",
            "-ExecutionPolicy", "Bypass", "-File", script, "-Op", op, "-Fix", fix, "-Run", run_id]
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=TIMEOUT_S)
    except subprocess.TimeoutExpired:
        log_msg(f"Error: {fix} did not finish within {TIMEOUT_S} seconds.")
        emit_result(op, fix, run_id, "failure", "timed-out")
        return 1
    except Exception as e:
        log_msg(f"Error: could not run PowerShell: {e.__class__.__name__}")
        emit_result(op, fix, run_id, "failure", "change-failed")
        return 1
    return 0 if proc.returncode == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
