#!/usr/bin/env python3
"""Isolates and releases THIS machine for real. Only for a throwaway Mac or Windows machine: it cuts the network.

.github/workflows/isolate-real-test.yml runs it on GitHub's own machines, with a real Wazuh manager in a Linux VM next to
a real Wazuh agent. The manager sends the commands through its API, as the NixGuard app does, and the results are read
from the manager's alerts. No NixGuard server is contacted.

    python3 tests/real/isolate_real.py <manager's IP address> <agent name>

NIXGUARD_TEST_VM is the command, as a JSON list, that starts a root shell in the VM which reads its commands from stdin.
"""
import json
import os
import re
import secrets
import socket
import struct
import subprocess
import sys
import threading
import time

WINDOWS = os.name == "nt"
MANAGER, AGENT = sys.argv[1], sys.argv[2]
VM = json.loads(os.environ["NIXGUARD_TEST_VM"])
OUTSIDE = (("1.1.1.1", 443), ("8.8.8.8", 443))
LISTEN_PORT = 8099
if WINDOWS:
    HOSTS, STATE = r"C:\Windows\System32\drivers\etc\hosts", r"C:\Program Files\NixGuard\isolate"
    BIN = r"C:\Program Files (x86)\ossec-agent\active-response\bin"
    AR_LOG = r"C:\Program Files (x86)\ossec-agent\active-response\active-responses.log"
    SUFFIX, TICK = ".exe", 5 * 60
else:
    HOSTS, STATE = "/etc/hosts", "/var/db/nixguard-isolate"
    BIN, AR_LOG = "/Library/Ossec/active-response/bin", "/Library/Ossec/logs/active-responses.log"
    SUFFIX, TICK = ".sh", 60
failures = 0


def check(name, ok, detail=""):
    global failures
    failures += not ok
    print(f"{time.strftime('%H:%M:%S')} {'PASS' if ok else 'FAIL'} {name}{f'  [{detail}]' if detail != '' else ''}", flush=True)
    return ok


def sh(argv, timeout=120, **more):
    try:
        done = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, **more)
        return done.stdout.decode("utf-8", "replace").replace("\0", "").strip()
    except subprocess.TimeoutExpired:
        return "(timed out)"


def root(*argv, **more):
    return sh(list(argv) if WINDOWS else ["sudo", *argv], **more)


def powershell(script):
    return sh(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script])


def vm(line):
    return sh(VM, input=line.encode() + b"\n") # not as an argument: wsl and ssh each have their own quoting


def manager(*words):
    return vm("bash /opt/nixguard-test/manager.sh " + " ".join("'" + w + "'" for w in words))


def wait(seconds, condition, every=3):
    end = time.time() + seconds
    while True:
        value = condition()
        if value or time.time() > end:
            return value
        time.sleep(every)


# --- What this machine can reach -------------------------------------------------------------------------------------
def tcp(address, port, timeout=5):
    try:
        socket.create_connection((address, port), timeout=timeout).close()
        return True
    except OSError:
        return False


def other_protocols(me):
    """Sends a packet of some protocols that are not TCP, UDP or ICMP to the manager (4 IP in IP, 47 GRE, 50 ESP, 253 for
    tests) and returns the ones that got there. Windows says "sent" for a packet its firewall drops, so only that counts."""
    arrived = []
    listener = threading.Thread(target=lambda: arrived.append(manager("protocols", me, "4", "47", "50", "253")))
    listener.start()
    while listener.is_alive():
        for protocol in (4, 47, 50, 253):
            with socket.socket(socket.AF_INET, socket.SOCK_RAW, protocol) as s:
                s.sendto(b"\0\0\x08\0" + b"x" * 60, (MANAGER, 0))
        time.sleep(1)
    return arrived[0]


def dns(server="1.1.1.1"):
    """One hand-made question for example.com over UDP, so that no cache answers it."""
    question = struct.pack("!6H", secrets.randbelow(65536), 0x0100, 1, 0, 0, 0) + b"\7example\3com\0" + struct.pack("!2H", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(4)
        try:
            s.sendto(question, (server, 53))
            return len(s.recv(512)) > 12
        except OSError:
            return False


class Session:
    """One connection to the VM's echo service that stays open, like one an attacker already has."""
    def __init__(self):
        self.socket = socket.create_connection((MANAGER, 9099), timeout=5)

    def alive(self):
        word = secrets.token_hex(4).encode() + b"\n"
        try:
            self.socket.settimeout(5)
            self.socket.sendall(word)
            return self.socket.recv(64) == word
        except OSError:
            return False


def listen():
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", LISTEN_PORT))
    server.listen()

    def serve():
        while True:
            server.accept()[0].close()
    threading.Thread(target=serve, daemon=True).start()


def own_address():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((MANAGER, 9))
        return s.getsockname()[0]


def agent_connected():
    if WINDOWS:
        return "1514" in powershell("Get-NetTCPConnection -State Established -RemotePort 1514 -ErrorAction SilentlyContinue | "
                                    "Where-Object { $_.OwningProcess -in (Get-Process wazuh-agent).Id } | ForEach-Object RemotePort")
    return ":1514" in root("lsof", "-nP", "-a", "-c", "wazuh-agentd", "-iTCP", "-sTCP:ESTABLISHED")


def restart_agent():
    if WINDOWS:
        return powershell("Restart-Service WazuhSvc -Force")
    return root("/Library/Ossec/bin/wazuh-control", "restart")


# --- What isolation changes on this machine ----------------------------------------------------------------------------
def firewall():
    """Everything of the firewall that must be the same after a release."""
    if WINDOWS:
        return powershell("Get-NetFirewallProfile -PolicyStore PersistentStore | ForEach-Object { $_.Name + ' ' + $_.Enabled + ' ' + "
                          "$_.DefaultInboundAction + ' ' + $_.DefaultOutboundAction }; (Get-NetFirewallRule -PolicyStore PersistentStore).Count; "
                          "@(Get-NetFirewallRule -PolicyStore PersistentStore -Group 'NixGuard Isolate' -ErrorAction SilentlyContinue).Count")
    text = "\n".join(root("pfctl", *args) for args in (["-sr"], ["-sn"], ["-s", "info"], ["-a", "nixguard/isolate", "-sr"]))
    kept = [line for line in text.splitlines() if re.match(r"(Status|(no )?scrub|anchor|nat|rdr|pass|block|dummynet)", line)]
    return "\n".join(re.sub(r"(Status: \w+).*", r"\1", line) for line in kept) # without how long pf has been on


def timer_exists():
    if WINDOWS:
        return subprocess.run(["schtasks", "/Query", "/TN", "NixGuard Isolate"], capture_output=True).returncode == 0
    return subprocess.run(["sudo", "launchctl", "print", "system/com.nixguard.isolate"], capture_output=True).returncode == 0


def hosts():
    with open(HOSTS, "rb") as f:
        return f.read()


def drop_rules():
    """What an attacker, or another program that manages the firewall, could do."""
    if WINDOWS:
        return powershell("Get-NetFirewallRule -Group 'NixGuard Isolate' | Remove-NetFirewallRule")
    return root("pfctl", "-a", "nixguard/isolate", "-F", "rules") + root("pfctl", "-f", "/etc/pf.conf")


def set_expired():
    if WINDOWS:
        with open(os.path.join(STATE, "expires_at"), "w") as f:
            f.write("1000")
        return ""
    return root("bash", "-c", f"echo 1000 > {STATE}/expires_at")


# --- The commands, from the manager --------------------------------------------------------------------------------------
def send(agent, script, *args):
    """Sends it as the app does and returns (run id, the manager's alert as "<rule> <reason>")."""
    run = "ngr-" + secrets.token_hex(10)
    args = [run if a is None else a for a in args]
    answer = manager("send", agent, f"!{script}{SUFFIX}", json.dumps(args))
    started = time.time()
    alert = wait(120, lambda: manager("alerts", run))
    print(f"         {script} {args}: {alert or 'no alert'} after {time.time() - started:.0f} s; manager said {answer[:160]}", flush=True)
    if not alert:
        print(manager("trace", run), flush=True)
    return run, alert


def isolated_checks(label, session, me):
    check(f"{label}: no TCP to the internet", not any(tcp(*o) for o in OUTSIDE))
    check(f"{label}: no DNS", not dns() and not dns("8.8.8.8"))
    check(f"{label}: no ping", subprocess.run(["ping", "-n" if WINDOWS else "-c", "2", "1.1.1.1"], capture_output=True).returncode != 0)
    check(f"{label}: no other port on the manager", not tcp(MANAGER, 9099) and not tcp(MANAGER, 22))
    if session:
        check(f"{label}: a connection from before is cut", not session.alive())
    check(f"{label}: the manager cannot open a connection to this machine", manager("reach", me, str(LISTEN_PORT)) == "no")
    check(f"{label}: port 1514 of the manager still answers", tcp(MANAGER, 1514))
    if WINDOWS:
        arrived = other_protocols(me)
        check(f"{label}: no tunnel (GRE, ESP) or unusual protocol, not even to the manager", arrived == "arrived:", arrived)


def main():
    listen()
    me = own_address()
    session = Session()
    before_hosts, before_firewall = hosts(), firewall()
    print(before_firewall, flush=True)
    check("before: the internet, DNS and the VM's service are reachable", all(tcp(*o) for o in OUTSIDE) and dns() and session.alive())
    check("before: the manager can open a connection to this machine", manager("reach", me, str(LISTEN_PORT)) == "yes", me)
    if WINDOWS:
        arrived = other_protocols(me)
        # Hyper-V's network between Windows and the VM drops IP in IP and GRE by itself, so those two may never arrive.
        check("before: unusual protocols reach the manager", arrived.endswith("50 253"), arrived)
    if not check("before: the agent is active", wait(180, lambda: manager("agent", AGENT).endswith(" active") and agent_connected())):
        return
    agent = manager("agent", AGENT).split()[0]

    _, alert = send(agent, "nixguard-isolate-host", "203.0.113.9", None, "60")
    check("the wrong manager address is refused", alert == "100927 manager_mismatch", alert)
    check("a refusal changes nothing", firewall() == before_firewall and hosts() == before_hosts and tcp(*OUTSIDE[0]))

    _, alert = send(agent, "nixguard-isolate-host", MANAGER, None, "60")
    if check("isolate: the manager gets rule 100926", alert == "100926 isolated", alert):
        isolated_checks("isolated", session, me)
        check("the manager's name is pinned", b"# nixguard-isolate" in hosts())
        check("the release timer is there", timer_exists())
        restart_agent()
        check("a restarted agent finds its manager again", wait(90, agent_connected))
        _, alert = send(agent, "nixguard-isolate-host", MANAGER, None, "120")
        check("isolate again: extended", alert == "100926 already_isolated", alert)
        isolated_checks("isolated again", None, me)
    _, alert = send(agent, "nixguard-release-host", None)
    check("release: the manager gets rule 100928", alert == "100928 released", alert)
    check("released: the internet and DNS are back", wait(30, lambda: all(tcp(*o) for o in OUTSIDE) and dns()))
    check("released: the manager can open a connection again", manager("reach", me, str(LISTEN_PORT)) == "yes")
    check("released: the hosts file is byte for byte what it was", hosts() == before_hosts)
    check("released: the firewall is what it was", firewall() == before_firewall, "" if firewall() == before_firewall else firewall())
    check("released: the timer and the saved state are gone", not timer_exists() and not os.path.exists(STATE))
    time.sleep(45) # so that GitHub's runner can report in between

    run, alert = send(agent, "nixguard-isolate-host", MANAGER, None, "60")
    if check("isolate a second time", alert == "100926 isolated", alert):
        for _ in range(2): # the timer may run in this very moment and put them back at once; after that it is a whole tick away
            drop_rules()
            opened = wait(20, lambda: tcp(*OUTSIDE[0]))
            if opened:
                break
        if not WINDOWS: # reloading pf.conf changed the main rules too, and a release must not undo that
            before_firewall = firewall()
        check("without the rules the network is open", opened)
        started = time.time()
        check("the timer puts the rules back by itself", wait(TICK + 90, lambda: not tcp(*OUTSIDE[0]) and not tcp(*OUTSIDE[1])), f"{time.time() - started:.0f} s")
        time.sleep(20 if WINDOWS else 5) # the timer is reading back what it loaded
        isolated_checks("put back", None, me)
        set_expired()
        started = time.time()
        if WINDOWS: # it was just seen to run by itself; after five more minutes offline GitHub gives up on the machine
            sh(["schtasks", "/Run", "/TN", "NixGuard Isolate"])
        check("at the end of its time the machine releases itself", wait(TICK + 90, lambda: tcp(*OUTSIDE[0])), f"{time.time() - started:.0f} s")
        alert = wait(90, lambda: "100928 expired" in manager("alerts", run))
        check("the manager hears of that too", bool(alert))
        time.sleep(15)
        check("after that: hosts file, firewall and timer are what they were",
              hosts() == before_hosts and firewall() == before_firewall and not timer_exists(), firewall())
        left = os.listdir(STATE) if os.path.isdir(STATE) else []
        check("after that: nothing is left but, on Windows, the program that was running", set(left) <= ({"nixguard-release-host.exe"} if WINDOWS else set()), left)
    _, alert = send(agent, "nixguard-release-host", None)
    check("releasing a machine that is not isolated is harmless", alert == "100928 not_isolated", alert)


def rescue():
    """Whatever happens, this machine gets its network back, or nobody would ever see the log."""
    program = os.path.join(BIN, "nixguard-release-host" + SUFFIX)
    return root(*([program, "--local"] if WINDOWS else ["bash", program, "--local"]))


if __name__ == "__main__":
    alarm = threading.Timer(28 * 60, lambda: (print("FAIL took too long", flush=True), rescue(), os._exit(1)))
    alarm.daemon = True
    alarm.start()
    try:
        main()
    finally:
        rescue()
        print("--- active-responses.log\n" + root(*(["cmd", "/c", "type", AR_LOG] if WINDOWS else ["cat", AR_LOG])))
        if not WINDOWS:
            print("--- pf\n" + root("pfctl", "-sr"))
    print("ALL PASSED" if not failures else f"{failures} FAILED")
    sys.exit(1 if failures else 0)
