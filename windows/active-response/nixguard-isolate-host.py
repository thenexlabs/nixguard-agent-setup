#!/usr/bin/env python3
# Wazuh Active Response script: cuts this Windows endpoint off the network except for its own Wazuh manager.
# NixGuard runs it as "!nixguard-isolate-host.exe" with extra_args [<allow>, <run id>, <minutes>]:
#   allow    the manager's addresses: 1 to 8 IPv4 or IPv6 literals separated by commas
#   run id   ngr-<20 hex>, echoed in the result line
#   minutes  60 to 10080: when this machine releases itself. Left out: 1440 (24 hours). There is no isolation without
#            an end, because a machine that lost its manager could never be told to release.
# nixguard-release-host.exe ends it, and has the firewall steps, the scheduled task and the clean-up. Both are described
# in README.md, "Isolate a host".
#
# How it blocks: only with block rules. In Windows Firewall a block rule wins over every allow rule, local or from a
# group policy, so nothing that exists has to be switched off, saved or put back, and default actions stay as they are.
# (Setting the default to "block" would not do: every existing allow rule would keep working.) What the block rules
# leave open: loopback; TCP out to the manager's ports 1514 and 1515; DHCP with the current servers and gateways; IPv6
# neighbour discovery; "packet too big" errors. No new connection comes in from anywhere, the manager included.
# DNS does not pass, because it is an easy way to carry data out. An agent configured with a manager name keeps working
# because the name is pinned in the hosts file for the time of the isolation.
#
# It refuses where Windows would not apply local rules: the firewall service is off, a policy turns a profile off or
# ignores local rules, or another firewall product is in charge.
#
# Order, so that no crash or mistake can strand the machine: check everything and refuse (nothing changed) - save the
# state - create the scheduled task that releases - pin the name - add the rules - connect to the manager - and if that
# fails, take it all back at once.
#
# Tests: tests/test_windows_isolate.py (fakes) and tests/real/isolate_real.py (a real Windows machine).
import ipaddress
import json
import ntpath
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import time

AGENT_DIR = r"C:\Program Files (x86)\ossec-agent"
# Wazuh Active Response log file for Windows
LOG_FILE = AGENT_DIR + r"\active-response\active-responses.log"
KEYS_FILE = AGENT_DIR + r"\client.keys"
CONFIG_FILE = AGENT_DIR + r"\ossec.conf"
BASE_DIR = r"C:\Program Files\NixGuard"
HOSTS_FILE = r"C:\Windows\System32\drivers\etc\hosts"
RELEASE_NAME = "nixguard-release-host.exe"
RELEASE_PROGRAM = os.path.join(os.path.dirname(os.path.abspath(sys.executable)), RELEASE_NAME)

TASK = "NixGuard Isolate"
MARK = "# nixguard-isolate"
RUN_ID_RE = re.compile(r"ngr-[a-f0-9]{20}")
NAME_RE = re.compile(r"[A-Za-z0-9]([A-Za-z0-9._-]{0,251}[A-Za-z0-9])?")
# Windows Firewall takes one protocol a rule. Every one but ICMP, TCP, UDP and ICMPv6, which have rules of their own.
OTHER_PROTOCOLS = [number for number in range(256) if number not in (1, 6, 17, 58)]
LOOPBACK = ("127.0.0.0/8", "::/127") # ::/127 is ::1 and ::, "no address"


def one_line(script):
    return " ".join(line.strip() for line in script.strip().splitlines())


# Read only. service, policy, local_rules and other_firewall as in nixguard-release-host. peers: who the Wazuh agent is
# connected to, as address|port. local: this machine's addresses. dhcp: DHCP servers and default gateways (a relay answers as the
# gateway). open: established TCP connections, for closing them after isolating.
PS_HOST = one_line(r"""
$ErrorActionPreference = 'Stop';
$ProgressPreference = 'SilentlyContinue';
$r = [ordered]@{ service = $false; policy = $false; local_rules = $true; other_firewall = $null; peers = @(); local = @(); dhcp = @(); open = @() };
$r.service = ([string](Get-Service -Name mpssvc).Status -eq 'Running');
foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore)) { if ([string]$p.AllowLocalFirewallRules -eq 'False') { $r.local_rules = $false } };
foreach ($p in @('Domain', 'Private', 'Public')) { try { $k = Get-ItemProperty -Path ('HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\' + $p + 'Profile') -ErrorAction Stop; if ($k.EnableFirewall -eq 0 -or $k.AllowLocalPolicyMerge -eq 0) { $r.policy = $true } } catch { } };
try { $r.other_firewall = (@(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName FirewallProduct -ErrorAction Stop | Where-Object { $_.displayName -notmatch 'Windows Defender|Windows Firewall|Microsoft Defender' }).Count -gt 0) } catch { };
$agent = @(Get-Process -Name 'wazuh-agent', 'ossec-agent' -ErrorAction SilentlyContinue | ForEach-Object { $_.Id });
$tcp = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue);
$r.peers = @($tcp | Where-Object { $agent -contains $_.OwningProcess } | ForEach-Object { [string]$_.RemoteAddress + '|' + [string]$_.RemotePort });
$r.open = @($tcp | ForEach-Object { [string]$_.LocalAddress + '|' + [string]$_.LocalPort + '|' + [string]$_.RemoteAddress + '|' + [string]$_.RemotePort });
$r.local = @(Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.IPAddress });
$r.dhcp = @(@(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'DHCPEnabled = TRUE' -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.DHCPServer }) + @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.NextHop }) | Where-Object { $_ });
$r | ConvertTo-Json -Compress -Depth 4;
""")

# Runs at start-up and every 5 minutes, on battery too (a laptop must not stay isolated because it is unplugged).
TASK_XML = r"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>NixGuard: keeps this machine isolated until its time is up, then releases it.</Description></RegistrationInfo>
  <Triggers>
    <BootTrigger><Enabled>true</Enabled></BootTrigger>
    <TimeTrigger><Repetition><Interval>PT5M</Interval></Repetition><StartBoundary>2020-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <ExecutionTimeLimit>PT15M</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author"><Exec><Command>"%s"</Command><Arguments>--tick</Arguments></Exec></Actions>
</Task>
"""


class Refused(Exception):
    """Nothing was changed. args: (reason, log text)."""


class Failed(Exception):
    """Something was changed and has to be taken back. args: (reason, log text)."""


def state_path(*parts):
    return os.path.join(BASE_DIR, "isolate", *parts)


def log_msg(msg):
    try:
        with open(LOG_FILE, "a") as f:
            f.write(f"nixguard-isolate-host: {msg}\n")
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
    """Same line shape as nixguard-remediate (Wazuh's ar_log_json decoder, stock rule 657)."""
    line = json.dumps({"version": 1, "command": "add", "parameters": {"program": "nixguard-isolate-host"},
                       "nixguard": {"action": "isolate-host", "target": agent_id(), "run": run_id, "result": result, "reason": reason}},
                      separators=(",", ":"))
    try:
        with open(LOG_FILE, "a") as f:
            f.write(f"{time.strftime('%Y/%m/%d %H:%M:%S')} active-response/bin/nixguard-isolate-host: {line}\n")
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


def run(argv, timeout=180):
    """True when the program ran and exited 0. Always an argument list, never a shell."""
    try:
        return subprocess.run(argv, capture_output=True, timeout=timeout).returncode == 0
    except Exception as e:
        log_msg(f"Error: could not run {ntpath.basename(argv[0])}: {e.__class__.__name__}")
        return False


def release_program(mode):
    return run([RELEASE_PROGRAM, mode], timeout=900)


# --- Addresses -----------------------------------------------------------------------------------------------------
def plain_ip(text):
    """An address object; an IPv4 address inside IPv6 becomes IPv4; None if it is not an address."""
    try:
        address = ipaddress.ip_address(text.split("%", 1)[0])
    except (ValueError, AttributeError):
        return None
    return getattr(address, "ipv4_mapped", None) or address


def parse_allow(text):
    if not isinstance(text, str) or len(text) > 400 or not re.fullmatch(r"[0-9A-Fa-f.:,]+", text):
        raise Refused("invalid_allow", "the manager addresses are missing or not a list of IP addresses.")
    items = text.split(",")
    if len(items) > 8:
        raise Refused("invalid_allow", "more than 8 manager addresses.")
    allow = []
    for item in items:
        address = None if "." in item and ":" in item else plain_ip(item)
        usable = address is not None and not (address.is_loopback or address.is_unspecified or address.is_multicast or address.is_link_local)
        if usable and address.version == 4:
            usable = 0 < int(address) >> 24 < 224
        elif usable:
            usable = int(address) >> 48 != 0 # not an old IPv4-in-IPv6 form
        if not usable:
            raise Refused("invalid_allow", "one of the manager addresses is not a usable IPv4 or IPv6 address.")
        if address not in allow:
            allow.append(address)
    return allow


def all_except(networks):
    """Every IPv4 and IPv6 address outside these networks, as the "first-last" ranges Windows Firewall takes."""
    ranges = []
    for version, top in ((4, 2 ** 32 - 1), (6, 2 ** 128 - 1)):
        make = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
        nets = sorted((int(n.network_address), int(n.broadcast_address)) for n in map(ipaddress.ip_network, networks) if n.version == version)
        start = 0
        for first, last in nets:
            if first > start:
                ranges.append((make(start), make(first - 1)))
            start = max(start, last + 1)
        if start <= top:
            ranges.append((make(start), make(top)))
    return [str(a) if a == b else f"{a}-{b}" for a, b in ranges]


def build_rules(allow, dhcp):
    """The block rules. The first two cut off every address that is not needed at all, for every protocol. The others
    narrow what the needed addresses (the manager, DHCP, link-local for neighbour discovery) may be used for: of the
    protocols, only TCP, UDP and ICMP (no tunnel such as GRE or ESP)."""
    managers = [str(a) for a in allow]
    needed = managers + [str(a) for a in dhcp] + ["255.255.255.255", "fe80::/10", "ff02::/16"] + list(LOOPBACK)
    outside, anyone = all_except(needed), all_except(LOOPBACK)
    v4, v6 = [r for r in anyone if ":" not in r], [r for r in anyone if ":" in r]
    icmp4 = ["0", "4", "5", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18"] # 3, unreachable, stays: path MTU
    icmp6 = ["1", "3", "4", "128", "129", "137", "138", "139", "140"] # 2 (too big) and 130 to 136 (MLD, discovery) stay
    rule = lambda direction, protocol, remote, **more: dict(direction=direction, protocol=protocol, remote=remote, **more)
    return [
        rule("Outbound", "Any", outside),
        rule("Inbound", "Any", outside),
        rule("Outbound", "TCP", all_except(managers + list(LOOPBACK))),
        rule("Outbound", "TCP", managers, remote_ports=["1-1513", "1516-65535"]),
        rule("Inbound", "TCP", anyone),
        rule("Outbound", "UDP", anyone, remote_ports=["1-66", "68-546", "548-65535"]),
        rule("Outbound", "UDP", anyone, remote_ports=["67"], local_ports=["1-67", "69-65535"]),
        rule("Outbound", "UDP", anyone, remote_ports=["547"], local_ports=["1-545", "547-65535"]),
        rule("Inbound", "UDP", anyone, local_ports=["1-67", "69-545", "547-65535"]),
        rule("Inbound", "UDP", anyone, local_ports=["68"], remote_ports=["1-66", "68-65535"]),
        rule("Inbound", "UDP", anyone, local_ports=["546"], remote_ports=["1-546", "548-65535"]),
        rule("Outbound", "ICMPv4", v4),
        rule("Inbound", "ICMPv4", v4, icmp_types=icmp4),
        rule("Outbound", "ICMPv6", v6, icmp_types=icmp6),
        rule("Inbound", "ICMPv6", v6, icmp_types=icmp6),
        rule("Outbound", "Other", anyone, protocols=OTHER_PROTOCOLS),
        rule("Inbound", "Other", anyone, protocols=OTHER_PROTOCOLS),
    ]


# --- This machine ----------------------------------------------------------------------------------------------------
def read_host():
    argv = [system_program("WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive",
            "-ExecutionPolicy", "Bypass", "-Command", PS_HOST]
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=180)
        out = proc.stdout.decode("utf-8", "replace") if isinstance(proc.stdout, bytes) else (proc.stdout or "")
        host = json.loads([line for line in out.splitlines() if line.strip()][-1])
        host["local"] = [a for a in map(plain_ip, host["local"]) if a]
        host["dhcp"] = sorted({a for a in map(plain_ip, host["dhcp"]) if a and a.version == 4 and not a.is_unspecified})[:16]
        host["peers"] = [(plain_ip(a), int(p)) for a, p in (row.split("|") for row in host["peers"])]
        host["open"] = [(plain_ip(a), int(b), plain_ip(c), int(d)) for a, b, c, d in (row.split("|") for row in host["open"])]
        return host
    except Exception as e:
        log_msg(f"Error: the state of this machine could not be read: {e.__class__.__name__}")
        return None


def configured_managers():
    try:
        with open(CONFIG_FILE, encoding="utf-8", errors="replace") as f:
            text = re.sub(r"<!--.*?-->", "", f.read(), flags=re.S)
    except OSError:
        return []
    return [a.strip() for client in re.findall(r"<client>(.*?)</client>", text, re.S)
            for a in re.findall(r"<address>([^<]*)</address>", client) if a.strip()]


def resolve(name):
    try:
        return {a for a in (plain_ip(info[4][0]) for info in socket.getaddrinfo(name, 1514, type=socket.SOCK_STREAM)) if a}
    except (OSError, UnicodeError):
        return set()


def manager_answers(peer):
    try:
        socket.create_connection((str(peer), 1514), timeout=5).close()
        return True
    except OSError:
        return False


def names_to_pin(allow, peer):
    """[(address, name)] for the names in ossec.conf. Refuses if the agent could not find its manager again."""
    configured = configured_managers()
    if not configured:
        raise Refused("agent_config_unreadable", "no manager address found in the agent's ossec.conf.")
    pins, can_reconnect = [], False
    for name in configured:
        address = plain_ip(name)
        if address:
            can_reconnect = can_reconnect or address in allow
            continue
        if not NAME_RE.fullmatch(name):
            raise Refused("agent_config_unreadable", "a manager name in ossec.conf is not a host name.")
        leads_to = resolve(name)
        found = [a for a in allow if a in leads_to] or ([peer] if len(configured) == 1 else [])
        pins += [(a, name) for a in found]
        can_reconnect = can_reconnect or bool(found)
    if not can_reconnect:
        raise Refused("manager_mismatch", "no manager in the agent's ossec.conf leads to an allowed address, so it could not reconnect.")
    return pins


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


def save_times(expires_at, minutes, run_id):
    put("minutes", minutes)
    put("expires_at", expires_at)
    put("awake", 0)
    put("run", run_id)


def make_state_folder():
    """For SYSTEM and administrators only."""
    os.makedirs(state_path(), exist_ok=True)
    if not run([system_program("icacls.exe"), state_path(), "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F"]):
        raise Failed("error", "could not protect the state folder.")


def schedule():
    program, xml = state_path(RELEASE_NAME), state_path("task.xml")
    try:
        shutil.copyfile(RELEASE_PROGRAM, program)
    except OSError:
        # Still in use by the task on an "isolate again": the copy that is there works.
        if not os.path.exists(program):
            return False
    with open(xml, "w", encoding="utf-16") as f:
        f.write(TASK_XML % program)
    schtasks = system_program("schtasks.exe")
    return run([schtasks, "/Create", "/TN", TASK, "/XML", xml, "/F"]) and run([schtasks, "/Query", "/TN", TASK])


def pin_hosts(pins):
    if not pins:
        return True
    try:
        with open(HOSTS_FILE, "rb") as f:
            original = f.read()
        pinned = original + (b"" if not original or original.endswith(b"\n") else b"\r\n")
        pinned += "".join(f"{address} {name} {MARK}\r\n" for address, name in pins).encode("ascii")
        for name, data in (("hosts.orig", original), ("hosts.pinned", pinned)):
            with open(state_path(name), "wb") as f:
                f.write(data)
        with open(HOSTS_FILE, "r+b") as f: # not "w": that is refused on some machines, and this keeps the permissions
            f.write(pinned)
            f.truncate()
        with open(HOSTS_FILE, "rb") as f:
            written = f.read() == pinned
    except OSError:
        return False
    run([system_program("ipconfig.exe"), "/flushdns"], timeout=60)
    return written


# --- Apply ---------------------------------------------------------------------------------------------------------
def check_isolated(allow, peer, names):
    """The rules are in place. The manager must still answer a new connection, and its name must lead there."""
    for attempt in range(3):
        if manager_answers(peer):
            break
        time.sleep(1)
    else:
        raise Failed("manager_unreachable", "no connection to the manager with the rules in place.")
    for name in names:
        found = resolve(name)
        if not found or not found <= set(allow):
            raise Failed("manager_name_unresolved", "the manager's name does not lead to an allowed address without DNS.")


def cut_sessions(host, allow):
    """The rules already stop other connections. This also closes the IPv4 ones here (Windows has no such call for
    IPv6), so that an idle one cannot wake up after the release. Best effort."""
    try:
        import ctypes
        set_tcp_entry = ctypes.windll.iphlpapi.SetTcpEntry
        for local, local_port, remote, remote_port in host["open"]:
            if not (local and remote) or remote.version != 4 or local.version != 4 or remote.is_loopback or remote in allow or remote in host["local"]:
                continue
            port = lambda number: struct.pack("!H", number) + b"\0\0"
            row = struct.pack("<I", 12) + local.packed + port(local_port) + remote.packed + port(remote_port) # 12: delete
            set_tcp_entry(ctypes.create_string_buffer(row, len(row)))
    except Exception as e:
        log_msg(f"Warning: could not close older connections: {e.__class__.__name__}")


def isolate_again(host, allow, peer, names, rules, expires_at, minutes, run_id):
    """Isolated already: the rules are replaced (the manager list may differ) and the time is extended, never shortened.
    What was saved before the first isolation stays. On any failure the machine stays isolated as it was."""
    old = get("expires_at")
    now = int(time.time())
    if isinstance(old, int) and expires_at < old <= now + 10080 * 60:
        expires_at, minutes = old, (old - now + 59) // 60
    if not os.path.exists(state_path("previous.json")):
        put("previous.json", get("rules.json"))
    put("phase", "extending")
    try:
        put("rules.json", rules)
        if not schedule():
            raise Failed("schedule_failed", "the scheduled task that releases could not be created.")
        if not release_program("--load"):
            raise Failed("rules_failed", "the new rules are not in place.")
        check_isolated(allow, peer, names)
        save_times(expires_at, minutes, run_id)
    except Exception as e:
        reason, text = e.args if isinstance(e, Failed) else ("error", f"{e.__class__.__name__}.")
        log_msg(f"Error: {text} This machine stays isolated as it was.")
        if not release_program("--restore-previous"):
            log_msg("Error: the older rules did not load; the scheduled task keeps trying.")
        emit_result(run_id, "failure", reason)
        return 1
    put("phase", "isolated")
    os.remove(state_path("previous.json"))
    cut_sessions(host, allow)
    log_msg(f"This machine was isolated already; it now stays so for {minutes} minutes.")
    emit_result(run_id, "success", "already_isolated")
    return 0


def isolate(host, allow, peer, pins, rules, expires_at, minutes, run_id):
    try:
        make_state_folder()
        put("phase", "applying")
        save_times(expires_at, minutes, run_id)
        put("rules.json", rules)
        if not schedule():
            raise Failed("schedule_failed", "the scheduled task that releases could not be created.")
        if not pin_hosts(pins):
            raise Failed("hosts_pin_failed", "could not write the manager's name to the hosts file.")
        if not release_program("--load"):
            raise Failed("rules_failed", "Windows did not put the rules in place.")
        check_isolated(allow, peer, [name for _, name in pins])
        put("phase", "isolated")
    except Exception as e:
        reason, text = e.args if isinstance(e, Failed) else ("error", f"{e.__class__.__name__}.")
        log_msg(f"Error: {text} Rolling back.")
        if not release_program("--rollback"):
            log_msg("Error: the roll back failed; the scheduled task keeps trying.")
            reason = "rollback_failed"
        emit_result(run_id, "failure", reason)
        return 1
    cut_sessions(host, allow)
    log_msg(f"This machine is isolated: only {', '.join(map(str, allow))} on ports 1514 and 1515, for {minutes} minutes.")
    emit_result(run_id, "success", "isolated")
    return 0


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


def main():
    run_id = ""
    try:
        input_data = sys.stdin.readline()
        if not input_data.strip():
            raise Refused("no_input", "no input received from stdin.")
        try:
            args = json.loads(input_data)["parameters"]["extra_args"]
        except (ValueError, KeyError, TypeError):
            args = []
        args = args if isinstance(args, list) else []
        raw_run = args[1] if len(args) > 1 else ""
        if not (isinstance(raw_run, str) and RUN_ID_RE.fullmatch(raw_run)):
            raise Refused("invalid_run", "the run id is not ngr-<20 hex>.")
        run_id = raw_run
        if len(args) > 3:
            raise Refused("invalid_args", "more arguments than this program knows.")
        raw_minutes = args[2] if len(args) > 2 and args[2] not in ("", None) else "1440"
        raw_minutes = str(raw_minutes) if isinstance(raw_minutes, (str, int)) else ""
        if not re.fullmatch(r"[1-9][0-9]{1,4}", raw_minutes) or not 60 <= int(raw_minutes) <= 10080:
            raise Refused("invalid_expires", "the time is not 60 to 10080 whole minutes.")
        minutes = int(raw_minutes)
        allow = parse_allow(args[0])

        if not os.path.exists(RELEASE_PROGRAM):
            raise Refused("release_missing", f"{RELEASE_NAME} is not next to this program.")
        host = read_host()
        if host is None:
            raise Refused("error", "the state of this machine could not be read.")
        if set(allow) & set(host["local"]):
            raise Refused("is_manager", "a manager address is this machine's own address.")
        if host["service"] is not True:
            raise Refused("firewall_off", "the Windows Firewall service is not running.")
        if host["policy"] is True or host["local_rules"] is not True:
            raise Refused("policy_managed", "a policy turns the firewall off or ignores local rules, so they could not hold.")
        if host["other_firewall"] is True:
            raise Refused("other_firewall", "another firewall product is in charge on this machine.")
        # The manager this agent is talking to right now, whatever its configuration or the request says.
        if not host["peers"]:
            raise Refused("agent_not_connected", "the agent has no open connection to its manager; try again when it does.")
        peers = [address for address, port in host["peers"] if port == 1514]
        if not peers:
            raise Refused("manager_port", "the agent talks to its manager on another port than 1514.")
        peer = next((address for address in peers if address in allow), None)
        if peer is None:
            log_msg(f"The agent is connected to {peers[0]}:1514.")
            raise Refused("manager_mismatch", "the agent's own manager is not one of the allowed addresses, so isolating would cut it off.")
        pins = names_to_pin(allow, peer)
        if not manager_answers(peer):
            raise Refused("manager_unreachable", f"no TCP connection to {peer}:1514 even before isolating.")

        lock = take_lock(60)
        if lock is None:
            raise Refused("busy", "another isolate or release is still running.")
        with lock:
            rules = build_rules(allow, host["dhcp"])
            expires_at = int(time.time()) + minutes * 60
            if get("phase") in ("isolated", "extending"):
                return isolate_again(host, allow, peer, [name for _, name in pins], rules, expires_at, minutes, run_id)
            # Left over from a run that died, or whose state was lost: start clean.
            if not release_program("--rollback"):
                raise Refused("cleanup_failed", "an older isolation could not be removed.")
            return isolate(host, allow, peer, pins, rules, expires_at, minutes, run_id)
    except Refused as e:
        log_msg(f"Refused: {e.args[1]}")
        emit_result(run_id, "failure", e.args[0])
        return 1
    except Exception as e:
        log_msg(f"Fatal error during execution: {e.__class__.__name__}")
        emit_result(run_id, "failure", "error")
        return 1


if __name__ == "__main__":
    sys.exit(main())
