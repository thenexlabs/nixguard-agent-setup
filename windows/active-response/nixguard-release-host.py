#!/usr/bin/env python3
# Wazuh Active Response script: ends the network isolation that nixguard-isolate-host started on this Windows endpoint.
# NixGuard runs it as "!nixguard-release-host.exe" with extra_args [<run id>]. By hand, as Administrator on the machine:
#   & "C:\Program Files (x86)\ossec-agent\active-response\bin\nixguard-release-host.exe" --local
#
# It removes only what NixGuard added, all of it recognisable without any saved state: the Windows Firewall rules in the
# group "NixGuard Isolate", the lines marked "# nixguard-isolate" in the hosts file, the scheduled task "NixGuard
# Isolate" and the folder C:\Program Files\NixGuard\isolate. Firewall profiles that were off before are switched off
# again. No other rule is touched, so there is no policy to import and nothing added meanwhile gets lost.
#
# nixguard-isolate-host keeps a copy of this program in that folder, outside the agent's, and a scheduled task runs the
# copy as SYSTEM at start-up and every 5 minutes (--tick), so isolation ends on time even if the agent is gone. The tick
# releases when the time is up (by the clock, or by the time this machine has been awake, whichever comes first), puts
# rules back that something removed, and releases if nixguard-isolate-host died half way or the state is damaged.
# Windows keeps firewall rules over a restart, so isolation survives one.
#
# Tests: tests/test_windows_isolate.py (fakes) and tests/real/isolate_real.py (a real Windows machine).
import json
import ntpath
import os
import re
import shutil
import subprocess
import sys
import time

AGENT_DIR = r"C:\Program Files (x86)\ossec-agent"
# Wazuh Active Response log file for Windows
LOG_FILE = AGENT_DIR + r"\active-response\active-responses.log"
KEYS_FILE = AGENT_DIR + r"\client.keys"
# Program Files: only administrators can write there. Not below the agent's folder, which an uninstall deletes.
BASE_DIR = r"C:\Program Files\NixGuard"
HOSTS_FILE = r"C:\Windows\System32\drivers\etc\hosts"

TASK = "NixGuard Isolate"
MARK = b"# nixguard-isolate"
RUN_ID_RE = re.compile(r"ngr-[a-f0-9]{20}")
PROFILES = ("Domain", "Private", "Public")
TICK_MINUTES = 5

# Every PowerShell script below is fixed text: one statement per line, joined into one line, no double quote. Values go
# in through environment variables as JSON, never into the text.
def one_line(script):
    return " ".join(line.strip() for line in script.strip().splitlines())


# service: Windows Firewall is running. active: which profiles are on, as Windows applies them (local settings plus
# group policy). saved: the local setting (True, False, NotConfigured). local_rules: false when a policy makes Windows
# ignore local rules. policy: a group policy turns a profile off or ignores local rules. other_firewall: another product
# is registered as the firewall (null on Windows Server). rules / active_rules: our rules that are stored / applied.
PS_READ = one_line(r"""
$ErrorActionPreference = 'Stop';
$ProgressPreference = 'SilentlyContinue';
$r = [ordered]@{ service = $false; active = [ordered]@{}; saved = [ordered]@{}; local_rules = $true; policy = $false; other_firewall = $null; rules = @(); active_rules = @() };
$r.service = ([string](Get-Service -Name mpssvc).Status -eq 'Running');
foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore)) { $r.active[[string]$p.Name] = ([string]$p.Enabled -eq 'True'); if ([string]$p.AllowLocalFirewallRules -eq 'False') { $r.local_rules = $false } };
foreach ($p in @(Get-NetFirewallProfile -PolicyStore PersistentStore)) { $r.saved[[string]$p.Name] = [string]$p.Enabled };
foreach ($p in @('Domain', 'Private', 'Public')) { try { $k = Get-ItemProperty -Path ('HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\' + $p + 'Profile') -ErrorAction Stop; if ($k.EnableFirewall -eq 0 -or $k.AllowLocalPolicyMerge -eq 0) { $r.policy = $true } } catch { } };
try { $r.other_firewall = (@(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName FirewallProduct -ErrorAction Stop | Where-Object { $_.displayName -notmatch 'Windows Defender|Windows Firewall|Microsoft Defender' }).Count -gt 0) } catch { };
$r.rules = @(Get-NetFirewallRule -PolicyStore PersistentStore -Group 'NixGuard Isolate' -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.DisplayName });
$r.active_rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Group 'NixGuard Isolate' -ErrorAction SilentlyContinue | Where-Object { [string]$_.Enabled -eq 'True' -and [string]$_.Action -eq 'Block' } | ForEach-Object { [string]$_.DisplayName });
$r | ConvertTo-Json -Compress -Depth 4;
""")
# A rule with "protocols" becomes one rule for each of them, called "<name>/<protocol>". There are hundreds, so they are
# made through the firewall's COM interface: 2 seconds, where New-NetFirewallRule needs a minute. That interface gives a
# rule an id of its own, so everywhere here a rule is known by its display name.
PS_ADD = one_line(r"""
$ErrorActionPreference = 'Stop';
$ProgressPreference = 'SilentlyContinue';
$rules = ConvertFrom-Json -InputObject $env:NIXGUARD_AR_INPUT;
$fw = New-Object -ComObject HNetCfg.FwPolicy2;
foreach ($x in $rules) {
if ($x.protocols) {
foreach ($p in $x.protocols) {
$c = New-Object -ComObject HNetCfg.FWRule;
$c.Name = $x.name + '/' + $p;
$c.Grouping = 'NixGuard Isolate';
$c.Description = 'Added by NixGuard. Release the host in the NixGuard app to remove it.';
$c.Protocol = $p;
$c.RemoteAddresses = @($x.remote) -join ',';
$c.Direction = $(if ($x.direction -eq 'Inbound') { 1 } else { 2 });
$c.Action = 0;
$c.Profiles = 0x7fffffff;
$c.Enabled = $true;
$fw.Rules.Add($c);
};
continue;
};
$a = @{ Name = $x.name; DisplayName = $x.name; Group = 'NixGuard Isolate'; Description = 'Added by NixGuard. Release the host in the NixGuard app to remove it.'; PolicyStore = 'PersistentStore'; Direction = $x.direction; Action = 'Block'; Profile = 'Any'; Enabled = 'True'; Protocol = $x.protocol; RemoteAddress = @($x.remote) };
if ($x.remote_ports) { $a.RemotePort = @($x.remote_ports) };
if ($x.local_ports) { $a.LocalPort = @($x.local_ports) };
if ($x.icmp_types) { $a.IcmpType = @($x.icmp_types) };
New-NetFirewallRule @a | Out-Null;
};
""")
# Removes our rules, except the ones named in the input.
PS_REMOVE = one_line(r"""
$ErrorActionPreference = 'Stop';
$ProgressPreference = 'SilentlyContinue';
$keep = @(ConvertFrom-Json -InputObject $env:NIXGUARD_AR_INPUT | ForEach-Object { $_ });
@(Get-NetFirewallRule -PolicyStore PersistentStore -Group 'NixGuard Isolate' -ErrorAction SilentlyContinue | Where-Object { $keep -notcontains $_.DisplayName }) | Remove-NetFirewallRule;
""")
PS_PROFILES = one_line(r"""
$ErrorActionPreference = 'Stop';
$ProgressPreference = 'SilentlyContinue';
$want = ConvertFrom-Json -InputObject $env:NIXGUARD_AR_INPUT;
foreach ($n in @('Domain', 'Private', 'Public')) { if ($want.$n) { Set-NetFirewallProfile -PolicyStore PersistentStore -Name $n -Enabled $want.$n } };
""")


def state_path(*parts):
    return os.path.join(BASE_DIR, "isolate", *parts)


def log_msg(msg):
    try:
        with open(LOG_FILE, "a") as f:
            f.write(f"nixguard-release-host: {msg}\n")
    except Exception:
        pass


def agent_id():
    """The first field of client.keys; the key itself is never kept or logged."""
    try:
        with open(KEYS_FILE, encoding="ascii", errors="replace") as f:
            first = f.readline().split(" ", 1)[0]
        return first if re.fullmatch(r"[0-9]{3,10}", first) else ""
    except Exception:
        return ""


def emit_result(run_id, result, reason):
    """Same line shape as nixguard-unblock-ip (Wazuh's ar_log_json decoder; stock rule 657 matches "delete")."""
    line = json.dumps({"version": 1, "command": "delete", "parameters": {"program": "nixguard-release-host"},
                       "nixguard": {"action": "release-host", "target": agent_id(), "run": run_id, "result": result, "reason": reason}},
                      separators=(",", ":"))
    try:
        with open(LOG_FILE, "a") as f:
            f.write(f"{time.strftime('%Y/%m/%d %H:%M:%S')} active-response/bin/nixguard-release-host: {line}\n")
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


def powershell(command, value=None):
    """Runs one of the fixed scripts above. Returns its output, or None when it failed."""
    env = dict(os.environ)
    env["NIXGUARD_AR_INPUT"] = json.dumps(value)
    argv = [system_program("WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive",
            "-ExecutionPolicy", "Bypass", "-Command", command]
    try:
        proc = subprocess.run(argv, capture_output=True, env=env, timeout=180)
    except Exception as e:
        log_msg(f"Error: could not run PowerShell: {e.__class__.__name__}")
        return None
    if proc.returncode != 0:
        log_msg(f"Error: a PowerShell step failed (exit {proc.returncode}).")
        return None
    return proc.stdout.decode("utf-8", "replace") if isinstance(proc.stdout, bytes) else (proc.stdout or "")


def read_firewall():
    """What PS_READ prints, checked, or None."""
    out = powershell(PS_READ)
    try:
        state = json.loads([line for line in (out or "").splitlines() if line.strip()][-1])
        names = lambda value: [value] if isinstance(value, str) else [n for n in (value or []) if isinstance(n, str)]
        return {"service": state["service"] is True,
                "active": {p: state["active"].get(p) is True for p in PROFILES},
                "saved": {p: state["saved"].get(p) if state["saved"].get(p) in ("True", "False", "NotConfigured") else "" for p in PROFILES},
                "local_rules": state["local_rules"] is True,
                "policy": state["policy"] is True,
                "other_firewall": state["other_firewall"] is True,
                "rules": names(state["rules"]), "active_rules": names(state["active_rules"])}
    except Exception:
        log_msg("Error: the Windows Firewall state could not be read.")
        return None


# --- State ---------------------------------------------------------------------------------------------------------
def put(name, value):
    with open(state_path(name + ".tmp"), "w") as f:
        json.dump(value, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(state_path(name + ".tmp"), state_path(name))


def get(name):
    try:
        with open(state_path(name)) as f:
            return json.load(f)
    except Exception:
        return None


def delete(name):
    try:
        os.remove(state_path(name))
    except OSError:
        pass


def whole(value, low, high):
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


# --- Firewall ------------------------------------------------------------------------------------------------------
def in_place(state, names):
    return bool(names) and state["service"] and state["local_rules"] and all(state["active"].values()) and set(names) <= set(state["active_rules"])


def rule_names(rule):
    """The display names PS_ADD gives what this rule becomes."""
    return [f"{rule['name']}/{number}" for number in rule["protocols"]] if rule.get("protocols") else [rule["name"]]


def load_rules():
    """Adds the saved rules under new names, turns every profile on, reads it all back, then removes our older rules: at
    no moment is there less blocked than before."""
    rules = get("rules.json")
    before = read_firewall()
    if before is None or not isinstance(rules, list) or not rules:
        return False
    if get("profiles.json") is None:
        put("profiles.json", before["saved"])
    turn_on = {p: "True" for p in PROFILES if not before["active"][p]}
    generation = os.urandom(4).hex()
    named = [dict(rule, name=f"NixGuard Isolate {generation}-{i:02d}") for i, rule in enumerate(rules, 1)]
    names = [name for rule in named for name in rule_names(rule)]
    if powershell(PS_ADD, named) is None:
        return False
    if turn_on and powershell(PS_PROFILES, turn_on) is None:
        return False
    after = read_firewall()
    if after is None or not in_place(after, names):
        return False
    if set(after["rules"]) - set(names) and powershell(PS_REMOVE, names) is None:
        return False
    put("loaded.json", names)
    return True


def remove_rules():
    if powershell(PS_REMOVE, []) is None:
        return False
    after = read_firewall()
    if after is None or after["rules"] or after["active_rules"]:
        return False
    saved = get("profiles.json")
    if isinstance(saved, dict):
        # Only a profile we turned on, and only if it is still on.
        back = {p: saved[p] for p in PROFILES if saved.get(p) in ("False", "NotConfigured") and after["saved"][p] == "True"}
        if back and powershell(PS_PROFILES, back) is None:
            log_msg("Warning: could not switch a firewall profile back to how it was.")
    return True


# --- The hosts file, the scheduled task ------------------------------------------------------------------------------
def unpin_hosts():
    """Unchanged since the name was pinned: the saved bytes go back. Changed meanwhile: only our lines come out."""
    try:
        with open(HOSTS_FILE, "rb") as f:
            now = f.read()
        if MARK not in now:
            return
        back = b"".join(line for line in now.splitlines(keepends=True) if not line.rstrip().endswith(MARK))
        try:
            with open(state_path("hosts.pinned"), "rb") as pinned, open(state_path("hosts.orig"), "rb") as orig:
                if pinned.read() == now:
                    back = orig.read()
        except OSError:
            pass
        with open(HOSTS_FILE, "r+b") as f: # not "w": that is refused on some machines, and this keeps the permissions
            f.write(back)
            f.truncate()
        subprocess.run([system_program("ipconfig.exe"), "/flushdns"], capture_output=True, timeout=60)
    except Exception as e:
        log_msg(f"Warning: could not take NixGuard's lines out of the hosts file: {e.__class__.__name__}")


def clean_up():
    """The state first, then the task that would act on it. Windows does not let a running program delete its own file,
    so when the task itself releases, only this program's copy stays in the folder; it does nothing there."""
    shutil.rmtree(state_path(), ignore_errors=True)
    try:
        subprocess.run([system_program("schtasks.exe"), "/Delete", "/TN", TASK, "/F"], capture_output=True, timeout=60)
    except Exception:
        pass


# --- Release and tick ------------------------------------------------------------------------------------------------
def have_state():
    return os.path.isdir(state_path()) and get("phase") is not None


def release(run_id, reason, quiet=False, tick=False):
    """Every release goes through here. The phase is written first, so a crash at any point is finished by the next tick
    (and never mistaken for an isolation whose rules went missing). The result line comes before the clean-up."""
    if os.path.isdir(state_path()):
        put("phase", "releasing")
    if not remove_rules():
        log_msg("Error: NixGuard's isolation rules are still there after removing them. The scheduled task keeps trying.")
        # The task reports a failure once, not every time.
        if not quiet and not (tick and get("failed")):
            emit_result(run_id, "failure", "rules_still_present")
        if tick and os.path.isdir(state_path()):
            put("failed", True)
        return 1
    unpin_hosts()
    if not quiet:
        log_msg(f"This machine is no longer isolated ({reason}).")
        emit_result(run_id, "success", reason)
    if os.path.isdir(state_path()):
        put("phase", "done")
    clean_up()
    return 0


def restore_previous():
    """An "isolate again" that died or failed: the rules from before it."""
    if os.path.exists(state_path("previous.json")):
        os.replace(state_path("previous.json"), state_path("rules.json"))


def tick():
    phase, run_id = get("phase"), get("run")
    run_id = run_id if isinstance(run_id, str) and RUN_ID_RE.fullmatch(run_id) else ""
    if phase == "applying":
        log_msg("nixguard-isolate-host stopped half way: releasing.")
        return release(run_id, "interrupted", tick=True)
    if phase == "releasing":
        return release(run_id, "released", tick=True)
    if phase == "done":
        clean_up()
        return 0
    if phase not in ("isolated", "extending"):
        state = read_firewall()
        if state is None:
            return 1 # not known: the next tick looks again
        if state["rules"]:
            log_msg("The isolation state is missing or damaged: releasing.")
            return release(run_id, "state_lost", tick=True)
        unpin_hosts()
        clean_up()
        return 0
    expires_at, minutes, awake = get("expires_at"), get("minutes"), get("awake")
    # A damaged state must not isolate for ever.
    if not (whole(expires_at, 1, 10 ** 11) and whole(minutes, 1, 10 ** 5) and whole(awake, 0, 10 ** 6)):
        log_msg("The isolation state is damaged: releasing.")
        return release(run_id, "state_lost", tick=True)
    if time.time() >= expires_at or awake >= minutes:
        return release(run_id, "expired", tick=True)
    if phase == "extending":
        restore_previous()
        delete("loaded.json")
        put("phase", "isolated")
    put("awake", awake + TICK_MINUTES)
    state, names = read_firewall(), get("loaded.json")
    if state is not None and isinstance(names, list) and in_place(state, names):
        return 0
    for _ in range(3):
        if load_rules():
            log_msg("Put the isolation rules back.")
            return 0
        time.sleep(2)
    log_msg("Error: could not put the isolation rules back.")
    return release(run_id, "isolation_lost", tick=True)


def take_lock(seconds):
    """Held until this process ends. Returns the open file, or None."""
    try:
        os.makedirs(BASE_DIR, exist_ok=True)
        lock = open(os.path.join(BASE_DIR, "isolate.lock"), "a+b")
    except OSError:
        return None
    for attempt in range(seconds + 1):
        try:
            if os.name == "nt":
                import msvcrt
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else: # the tests
                import fcntl
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return lock
        except OSError:
            if attempt < seconds:
                time.sleep(1)
    lock.close()
    return None


def main(argv=()):
    mode = argv[0] if argv else ""
    # nixguard-isolate-host's own calls; it holds the lock.
    if mode == "--load":
        return 0 if load_rules() else 1
    if mode == "--rollback":
        return release("", "rolled_back", quiet=True)
    if mode == "--restore-previous":
        restore_previous()
        if not load_rules():
            return 1
        put("phase", "isolated")
        return 0
    if mode not in ("", "--local", "--if-isolated", "--tick"):
        print("Usage: nixguard-release-host [--local]", file=sys.stderr)
        return 2
    if mode == "--tick":
        lock = take_lock(0)
        if lock is None:
            return 0 # an isolate or release is running
        with lock:
            return tick()

    run_id = ""
    try:
        if not mode:
            input_data = sys.stdin.readline()
            if not input_data.strip():
                emit_result("", "failure", "no_input")
                return 1
            # Only the run id is read. A missing or malformed one does not stop a release.
            try:
                args = json.loads(input_data)["parameters"]["extra_args"]
                run_id = next((a for a in args if isinstance(a, str) and RUN_ID_RE.fullmatch(a)), "")
            except Exception:
                pass
        lock = take_lock(60)
        if lock is None:
            log_msg("Error: another isolate or release is still running.")
            emit_result(run_id, "failure", "busy")
            return 1
        with lock:
            if not have_state() or get("phase") == "done":
                state = read_firewall()
                if state is not None and not state["rules"]:
                    unpin_hosts()
                    clean_up()
                    if mode != "--if-isolated":
                        log_msg("Notice: this machine was not isolated.")
                        emit_result(run_id, "success", "not_isolated")
                    return 0
            return release(run_id, "released")
    except Exception as e:
        log_msg(f"Fatal error during execution: {e.__class__.__name__}")
        emit_result(run_id, "failure", "error")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
