# Checks for windows/active-response/nixguard-isolate-host.py and nixguard-release-host.py, runnable on any OS. A fake
# Windows stands in for PowerShell (firewall rules, profiles, connections, kept in memory), schtasks, icacls, ipconfig
# and the connection to the manager. What the block rules let through is checked by applying them to packets the way
# Windows Firewall documents it (any matching block rule wins). With PowerShell 7 (pwsh) on the PATH, the fixed
# PowerShell scripts are also run against stub cmdlets. No real Windows machine has run these programs yet.
# Run: python3 -m unittest discover -s tests -p "test_*.py"
import contextlib
import importlib.util
import io
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULT_LINE = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} active-response/bin/nixguard-(?:isolate|release)-host: (\{.*\})$")
RUN = "ngr-0123456789abcdef0123"
MGR, MGR6 = "203.0.113.10", "2001:db8::10"
PWSH = shutil.which("pwsh")
RULES = 15 + 2 * 252 # one for each protocol but ICMP, TCP, UDP and ICMPv6, both ways


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), os.path.join(ROOT, "windows", "active-response", f"{name}.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeWindows:
    def __init__(self, test, address=MGR, peer=(MGR, 1514)):
        self.dir = tempfile.mkdtemp()
        test.addCleanup(shutil.rmtree, self.dir, True)
        self.iso, self.rel = load("nixguard-isolate-host"), load("nixguard-release-host")
        self.base = os.path.join(self.dir, "NixGuard")
        self.state = os.path.join(self.base, "isolate")
        self.hosts = os.path.join(self.dir, "hosts")
        self.hosts_before = b"127.0.0.1 localhost\r\n# end" # no newline at the end, on purpose
        self.write(self.hosts, self.hosts_before)
        self.write(os.path.join(self.dir, "client.keys"), b"012 pc01 any 00secret00\n")
        self.write(os.path.join(self.dir, "ossec.conf"), f"<ossec_config>\n<client>\n<server>\n<!-- <address>old.example</address> -->\n<address>{address}</address></server></client></ossec_config>".encode())
        self.release_exe = os.path.join(self.dir, "nixguard-release-host.exe")
        self.write(self.release_exe, b"the release program")
        for module in (self.iso, self.rel):
            module.LOG_FILE = os.path.join(self.dir, "log")
            module.KEYS_FILE = os.path.join(self.dir, "client.keys")
            module.BASE_DIR, module.HOSTS_FILE = self.base, self.hosts
        self.iso.CONFIG_FILE, self.iso.RELEASE_PROGRAM = os.path.join(self.dir, "ossec.conf"), self.release_exe
        self.rules, self.other_rules = {}, ["Allow everything", "NixGuard Block 198.51.100.5"]
        self.profiles = {"Domain": "True", "Private": "True", "Public": "True"}
        self.forced_off, self.task, self.calls = set(), None, []
        self.host = {"service": True, "policy": False, "local_rules": True, "other_firewall": False, "peers": [f"{peer[0]}|{peer[1]}"],
                     "local": ["10.0.0.9", "2001:db8::9", "fe80::1%4", "127.0.0.1", "::1"], "dhcp": ["10.0.0.1", "10.0.0.1"],
                     "open": [f"10.0.0.9|50123|{MGR}|1514", "10.0.0.9|3389|198.51.100.66|4444"]}
        self.dns = {}
        self.manager_up, self.up_when_isolated = True, True
        self.fail = set() # add, remove, task, profiles, icacls

    @staticmethod
    def write(path, data):
        with open(path, "wb") as f:
            f.write(data)

    def read(self, path):
        with open(path, "rb") as f:
            return f.read()

    def firewall(self):
        active = {p: v == "True" and p not in self.forced_off for p, v in self.profiles.items()}
        return {"service": True, "active": active, "saved": self.profiles, "local_rules": True, "policy": False, "other_firewall": None,
                "rules": list(self.rules), "active_rules": list(self.rules)}

    def subprocess_run(self, argv, **kwargs):
        assert isinstance(argv, list) and all(isinstance(a, str) for a in argv) and not kwargs.get("shell"), argv
        name, code, out = argv[0].replace("\\", "/").rsplit("/", 1)[-1], 0, ""
        if name == "powershell.exe":
            assert argv[1:6] == ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"] and len(argv) == 7
            assert "\n" not in argv[6] and '"' not in argv[6] and MGR not in argv[6], "fixed text, one line"
            script, value = argv[6], json.loads(kwargs.get("env", {}).get("NIXGUARD_AR_INPUT", "null"))
            step = next(k for k, v in {"host": self.iso.PS_HOST, "read": self.rel.PS_READ, "add": self.rel.PS_ADD, "remove": self.rel.PS_REMOVE, "profiles": self.rel.PS_PROFILES}.items() if v == script)
            self.calls.append(step)
            if step in self.fail:
                code = 1
            elif step == "host":
                out = json.dumps(self.host)
            elif step == "read":
                out = "\r\n" + json.dumps(self.firewall()) + "\r\n"
            elif step == "add":
                for rule in value:
                    for name in self.rel.rule_names(rule):
                        assert name not in self.rules
                        self.rules[name] = rule
            elif step == "remove":
                self.rules = {k: v for k, v in self.rules.items() if k in value}
            else:
                self.profiles.update(value)
        elif name == "schtasks.exe":
            self.calls.append("schtasks " + argv[1])
            if argv[1] == "/Create":
                code = 1 if "task" in self.fail else 0
                if not code:
                    with open(argv[argv.index("/XML") + 1], encoding="utf-16") as f:
                        self.task = f.read()
            elif argv[1] == "/Query":
                code = 0 if self.task else 1
            else:
                self.task = None
        elif name == "nixguard-release-host.exe":
            code = self.rel.main(argv[1:])
        elif name == "icacls.exe":
            self.calls.append(argv)
            code = 1 if "icacls" in self.fail else 0
        else:
            assert name == "ipconfig.exe", argv
        return mock.Mock(returncode=code, stdout=out.encode(), stderr=b"")

    def connect(self, address, timeout=None):
        self.calls.append("connect")
        assert address[1] == 1514
        if not self.manager_up or (self.rules and (not self.up_when_isolated or blocked(self.rules.values(), "Outbound", "TCP", address[0], rport=1514))):
            raise OSError("timed out")
        return mock.Mock()

    def getaddrinfo(self, name, port, type=0):
        found = [line.split()[0].decode() for line in self.read(self.hosts).splitlines() if line.split()[1:2] == [name.encode()]]
        found = found or ([] if self.rules else self.dns.get(name, []))
        if not found:
            raise OSError("not found")
        return [(0, 0, 0, "", (a, port)) for a in found]

    @contextlib.contextmanager
    def patched(self, stdin=""):
        with mock.patch.object(subprocess, "run", self.subprocess_run), mock.patch.object(self.iso.socket, "create_connection", self.connect), \
                mock.patch.object(self.iso.socket, "getaddrinfo", self.getaddrinfo), mock.patch.object(sys, "stdin", io.StringIO(stdin)), \
                mock.patch.object(time, "sleep"), mock.patch.dict(os.environ, {"SystemRoot": r"C:\Windows"}):
            yield

    def payload(self, *args):
        return json.dumps({"version": 1, "command": "add", "parameters": {"extra_args": list(args), "alert": {}}}) + "\n"

    def isolate(self, *args, raw=None):
        with self.patched(self.payload(*args) if raw is None else raw):
            return self.iso.main()

    def release(self, *args, raw=None, mode=None):
        with self.patched(self.payload(*args) if raw is None else raw):
            return self.rel.main([mode] if mode else [])

    def tick(self):
        return self.release(mode="--tick")

    def results(self):
        try:
            return [json.loads(m.group(1)) for m in map(RESULT_LINE.match, self.read(os.path.join(self.dir, "log")).decode().splitlines()) if m]
        except OSError:
            return []

    def said(self):
        r = self.results()[-1]["nixguard"]
        return f"{r['action']} {r['result']} {r['reason']}"

    def get(self, name):
        return json.loads(self.read(os.path.join(self.state, name)))

    def put(self, name, value):
        self.write(os.path.join(self.state, name), json.dumps(value).encode())


def in_list(value, entries, parse):
    for entry in entries:
        first, _, last = entry.partition("-")
        if type(parse(first)) is type(value) and parse(first) <= value <= parse(last or first):
            return True
    return False


def blocked(rules, direction, protocol, remote, rport=None, lport=None, icmp=None):
    remote = ipaddress.ip_address(remote)
    for r in rules:
        if r["direction"] == direction and (r["protocol"] in ("Any", protocol) or protocol in map(str, r.get("protocols", ()))) and in_list(remote, r["remote"], ipaddress.ip_address) \
                and ("remote_ports" not in r or in_list(rport, r["remote_ports"], int)) and ("local_ports" not in r or in_list(lport, r["local_ports"], int)) \
                and ("icmp_types" not in r or in_list(icmp, r["icmp_types"], int)):
            return True
    return False


class Rules(unittest.TestCase):
    def setUp(self):
        iso = load("nixguard-isolate-host")
        self.rules = iso.build_rules([ipaddress.ip_address(MGR), ipaddress.ip_address(MGR6)], [ipaddress.ip_address("10.0.0.1")])

    def check(self, expected, *args, **kwargs):
        self.assertEqual(blocked(self.rules, *args, **kwargs), expected, (args, kwargs))

    def test_every_rule_blocks_and_none_allows(self):
        self.assertEqual({k for r in self.rules for k in r}, {"direction", "protocol", "protocols", "remote", "remote_ports", "local_ports", "icmp_types"})
        self.assertIn("Action = 'Block'", load("nixguard-release-host").PS_ADD)

    def test_manager_ports_only(self):
        for manager in (MGR, MGR6):
            for port in (1514, 1515):
                self.check(False, "Outbound", "TCP", manager, rport=port, lport=50000)
            for port in (1, 22, 443, 1513, 1516, 65535):
                self.check(True, "Outbound", "TCP", manager, rport=port, lport=50000)
            self.check(True, "Outbound", "UDP", manager, rport=1514, lport=50000)
            self.check(True, "Inbound", "TCP", manager, rport=1514, lport=3389)

    def test_everyone_else(self):
        for other in ("203.0.113.9", "203.0.113.11", "0.0.0.1", "10.0.0.1", "10.0.0.7", "126.255.255.255", "128.0.0.0", "169.254.169.254", "224.0.0.251", "255.255.255.254",
                      "2001:db8::f", "2001:db8::11", "::2", "fd00::1", "fe80::5", "ff02::fb", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"):
            for direction in ("Outbound", "Inbound"):
                for port in (22, 53, 443, 1514):
                    self.check(True, direction, "TCP", other, rport=port, lport=50000)
                    self.check(True, direction, "UDP", other, rport=port, lport=50000)
            if not other.startswith(("10.0.0.1", "fe80", "ff02")) or other == "10.0.0.7":
                for protocol in ("47", "50", "ICMPv4", "ICMPv6"):
                    self.check(True, "Outbound", protocol, other, icmp=8)

    def test_other_protocols(self):
        """Tunnels and everything else that is not TCP, UDP or ICMP, also to the addresses that stay reachable."""
        for remote in (MGR, MGR6, "10.0.0.1", "255.255.255.255", "fe80::1", "ff02::1", "203.0.113.9", "2001:db8::f"):
            for direction in ("Outbound", "Inbound"):
                for protocol in set(range(256)) - {1, 6, 17, 58}:
                    self.check(True, direction, str(protocol), remote)
        for direction in ("Outbound", "Inbound"):
            self.check(False, direction, "47", "127.0.0.1")

    def test_loopback(self):
        for local in ("127.0.0.1", "127.255.255.255", "::1"):
            for direction in ("Outbound", "Inbound"):
                self.check(False, direction, "TCP", local, rport=443, lport=50000)
                self.check(False, direction, "UDP", local, rport=53, lport=50000)

    def test_dhcp(self):
        for server in ("10.0.0.1", "255.255.255.255"):
            self.check(False, "Outbound", "UDP", server, rport=67, lport=68)
            self.check(True, "Outbound", "UDP", server, rport=67, lport=50000)
            self.check(True, "Outbound", "UDP", server, rport=53, lport=68)
        self.check(False, "Inbound", "UDP", "10.0.0.1", rport=67, lport=68)
        self.check(True, "Inbound", "UDP", "10.0.0.1", rport=5000, lport=68)
        self.check(True, "Outbound", "UDP", "198.51.100.1", rport=67, lport=68) # another "DHCP server"
        self.check(False, "Outbound", "UDP", "ff02::1:2", rport=547, lport=546)
        self.check(False, "Inbound", "UDP", "fe80::1", rport=547, lport=546)
        self.check(True, "Outbound", "UDP", "ff02::1:2", rport=547, lport=5000)

    def test_icmp(self):
        for icmp in (133, 134, 135, 136):
            for remote in ("fe80::1", "ff02::1", MGR6):
                self.check(False, "Outbound", "ICMPv6", remote, icmp=icmp)
                self.check(False, "Inbound", "ICMPv6", remote, icmp=icmp)
        for remote in ("fe80::1", MGR6):
            self.check(True, "Outbound", "ICMPv6", remote, icmp=128)
            self.check(True, "Inbound", "ICMPv6", remote, icmp=128)
        self.check(True, "Outbound", "ICMPv4", MGR, icmp=8)
        self.check(True, "Inbound", "ICMPv4", MGR, icmp=8)
        self.check(False, "Inbound", "ICMPv4", MGR, icmp=3)


class IsolateRelease(unittest.TestCase):
    def as_before(self, w, why=""):
        self.assertEqual((w.rules, w.other_rules, w.task), ({}, ["Allow everything", "NixGuard Block 198.51.100.5"], None), why)
        self.assertEqual(w.read(w.hosts), w.hosts_before, why)
        self.assertFalse(os.path.exists(w.state), why)

    def test_isolate_again_release(self):
        w = FakeWindows(self)
        self.assertEqual(w.isolate(f"{MGR},2001:DB8::10", RUN, "60"), 0)
        self.assertEqual(w.results(), [{"version": 1, "command": "add", "parameters": {"program": "nixguard-isolate-host"},
                                        "nixguard": {"action": "isolate-host", "target": "012", "run": RUN, "result": "success", "reason": "isolated"}}])
        self.assertEqual(len(w.rules), RULES)
        self.assertLess(w.calls.index("schtasks /Create"), w.calls.index("add"), "the release is scheduled before anything is blocked")
        self.assertIn("connect", w.calls[w.calls.index("add"):], "a new connection is made after the rules are in place")
        self.assertIn(os.path.join(w.state, "nixguard-release-host.exe"), w.task)
        for setting in ("<DisallowStartIfOnBatteries>false<", "<StopIfGoingOnBatteries>false<", "<BootTrigger>", "S-1-5-18"):
            self.assertIn(setting, w.task)
        icacls = next(c for c in w.calls if isinstance(c, list))
        self.assertEqual(icacls[1:], [w.state, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"])
        self.assertNotIn(b"00secret00", w.read(os.path.join(w.dir, "log")))
        first, names = w.get("expires_at"), set(w.rules)
        w.isolate(MGR, RUN, "1440")
        self.assertEqual(w.said(), "isolate-host success already_isolated")
        self.assertGreater(w.get("expires_at"), first)
        self.assertEqual((len(w.rules), set(w.rules) & names), (RULES, set()))
        self.assertTrue(blocked(w.rules.values(), "Outbound", "TCP", MGR6, rport=1514))
        later = w.get("expires_at")
        w.isolate(MGR, RUN, 60)
        self.assertEqual(w.get("expires_at"), later, "never shortened")
        self.assertEqual(w.release(RUN), 0)
        self.assertEqual((w.said(), w.results()[-1]["command"], w.results()[-1]["nixguard"]["run"]), ("release-host success released", "delete", RUN))
        self.as_before(w)
        w.release("x", RUN)
        self.assertEqual((w.said(), w.results()[-1]["nixguard"]["run"]), ("release-host success not_isolated", RUN))
        w.release(mode="--if-isolated")
        self.assertEqual(len(w.results()), 5)

    def test_default_time(self):
        w = FakeWindows(self)
        w.isolate(MGR, RUN)
        self.assertEqual(w.get("minutes"), 1440)

    def test_firewall_that_was_off_is_off_again(self):
        w = FakeWindows(self)
        w.profiles.update(Domain="False", Public="NotConfigured")
        before = dict(w.profiles)
        w.isolate(MGR, RUN, "60")
        self.assertEqual((w.said(), set(w.profiles.values())), ("isolate-host success isolated", {"True"}))
        w.isolate(MGR, RUN, "60")
        w.release(RUN)
        self.assertEqual(w.profiles, before)
        self.as_before(w)

    def test_manager_by_name(self):
        w = FakeWindows(self, address="soc.example.com")
        w.dns = {"soc.example.com": ["198.51.100.77", MGR]}
        w.isolate(MGR, RUN, "60")
        self.assertEqual(w.said(), "isolate-host success isolated")
        self.assertEqual(w.read(w.hosts), w.hosts_before + f"\r\n{MGR} soc.example.com # nixguard-isolate\r\n".encode())
        w.isolate(MGR, RUN, "60")
        self.assertEqual(w.said(), "isolate-host success already_isolated")
        w.release(RUN)
        self.as_before(w)
        w.isolate(MGR, RUN, "60")
        w.write(w.hosts, w.read(w.hosts) + b"192.0.2.50 printer\r\n")
        w.release(RUN)
        self.assertEqual(w.read(w.hosts), w.hosts_before + b"\r\n192.0.2.50 printer\r\n", "only our line goes")

    def test_name_that_moved_is_pinned_to_the_connected_manager(self):
        w = FakeWindows(self, address="soc.example.com")
        w.dns = {"soc.example.com": ["198.51.100.77"]}
        w.isolate(MGR, RUN, "60")
        self.assertIn(f"{MGR} soc.example.com".encode(), w.read(w.hosts))

    def refused(self, w, reason, *args, **kwargs):
        self.assertEqual(w.isolate(*args, **kwargs), 1, args)
        self.assertEqual((w.said(), len(w.results())), (f"isolate-host failure {reason}", 1), args)
        self.as_before(w, args)

    def test_refused_input(self):
        for bad in ["", None, 5, [MGR], f"{MGR};id", "$(id)", "manager.example.com", "203.0.113.256", "0203.0.113.10", f"{MGR},", f",{MGR}", f"{MGR},,{MGR}",
                    f"{MGR} {MGR}", "0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255", "::1", "::", "fe80::1", "ff02::1", "::ffff:203.0.113.10", "1:2:3",
                    "1::2::3", "2001:db8::12345", "203.0.113.0/24", "2001:db8::10%4", ",".join(f"1.0.0.{i}" for i in range(1, 9)) + f",{MGR}"]:
            self.refused(FakeWindows(self), "invalid_allow", bad, RUN, "60")
        for bad in ["59", "10081", "0", "-5", "60.5", "abc", "0100", "60;id", 60.5, True, ["60"], 99999999]:
            self.refused(FakeWindows(self), "invalid_expires", MGR, RUN, bad)
        for bad in ["", "ngr-xyz", RUN + '"}', "ngr-0123", None, 5]:
            w = FakeWindows(self)
            self.refused(w, "invalid_run", MGR, bad, "60")
            self.assertEqual(w.results()[0]["nixguard"]["run"], "")
        self.refused(FakeWindows(self), "invalid_args", MGR, RUN, "60", "more")
        self.refused(FakeWindows(self), "no_input", raw="")
        self.refused(FakeWindows(self), "invalid_run", raw="not json\n")

    def test_refused_machine(self):
        for change, reason in [({"service": False}, "firewall_off"), ({"policy": True}, "policy_managed"), ({"local_rules": False}, "policy_managed"),
                               ({"other_firewall": True}, "other_firewall"), ({"local": ["203.0.113.10"]}, "is_manager"), ({"peers": []}, "agent_not_connected"),
                               ({"peers": [f"{MGR}|11514"]}, "manager_port"), ({"peers": ["192.168.1.4|1514"]}, "manager_mismatch")]:
            w = FakeWindows(self)
            w.host.update(change)
            self.refused(w, reason, MGR, RUN, "60")
            self.assertEqual(w.calls, ["host"], "nothing was tried")
        w = FakeWindows(self); w.manager_up = False
        self.refused(w, "manager_unreachable", MGR, RUN, "60")
        w = FakeWindows(self); os.remove(w.release_exe)
        self.refused(w, "release_missing", MGR, RUN, "60")
        w = FakeWindows(self); w.fail.add("host")
        self.refused(w, "error", MGR, RUN, "60")
        self.refused(FakeWindows(self, address="198.51.100.4"), "manager_mismatch", MGR, RUN, "60")
        self.refused(FakeWindows(self, address="a b;id"), "agent_config_unreadable", MGR, RUN, "60")
        self.refused(FakeWindows(self, address=""), "agent_config_unreadable", MGR, RUN, "60")

    def test_dual_stack_peer(self):
        w = FakeWindows(self, peer=(f"::ffff:{MGR}", 1514))
        w.isolate(MGR, RUN, "60")
        self.assertEqual(w.said(), "isolate-host success isolated")

    def test_rolled_back(self):
        w = FakeWindows(self); w.up_when_isolated = False
        self.refused(w, "manager_unreachable", MGR, RUN, "60")
        self.assertIn("add", w.calls)
        for fail, reason in (("task", "schedule_failed"), ("icacls", "error"), ("add", "rules_failed")):
            w = FakeWindows(self); w.fail.add(fail)
            self.refused(w, reason, MGR, RUN, "60")
        w = FakeWindows(self); w.forced_off.add("Domain") # a policy PS_HOST did not see: the read-back does
        self.refused(w, "rules_failed", MGR, RUN, "60")
        w = FakeWindows(self, address="soc.example.com"); w.dns = {"soc.example.com": [MGR]}; os.remove(w.hosts)
        w.getaddrinfo = lambda *a, **k: [(0, 0, 0, "", (MGR, 1514))]
        w.isolate(MGR, RUN, "60")
        self.assertEqual((w.said(), w.rules, "add" in w.calls), ("isolate-host failure hosts_pin_failed", {}, False))

    def test_failed_roll_back_is_finished_by_the_task(self):
        w = FakeWindows(self); w.up_when_isolated = False
        original = w.subprocess_run
        def stuck_after_add(argv, **kwargs):
            if "add" in w.calls:
                w.fail.add("remove")
            return original(argv, **kwargs)
        w.subprocess_run = stuck_after_add
        w.isolate(MGR, RUN, "60")
        self.assertEqual(w.said(), "isolate-host failure rollback_failed")
        self.assertIsNotNone(w.task)
        w.subprocess_run = original
        w.tick(); w.tick()
        self.assertEqual((w.said(), len(w.results())), ("release-host failure rules_still_present", 2), "reported once")
        w.fail.clear()
        w.tick()
        self.assertEqual(w.said(), "release-host success released")
        self.as_before(w)

    def test_failed_again_keeps_the_first(self):
        w = FakeWindows(self)
        w.isolate(MGR, RUN, "60")
        end, rules = w.get("expires_at"), w.get("rules.json")
        w.up_when_isolated = False
        w.isolate(f"{MGR},{MGR6}", RUN, "120")
        self.assertEqual(w.said(), "isolate-host failure manager_unreachable")
        self.assertEqual((w.get("expires_at"), w.get("rules.json"), w.get("phase"), len(w.rules)), (end, rules, "isolated", RULES))
        self.assertTrue(blocked(w.rules.values(), "Outbound", "TCP", MGR6, rport=1514))
        w.release(RUN)
        self.as_before(w)

    def test_other_sessions_are_closed(self):
        w = FakeWindows(self)
        rows = []
        import ctypes
        windll = mock.Mock()
        windll.iphlpapi.SetTcpEntry = lambda buffer: rows.append(bytes(buffer))
        with mock.patch.object(ctypes, "windll", windll, create=True):
            w.isolate(MGR, RUN, "60")
        # MIB_TCPROW: state 12 (delete), then addresses and ports in network order. Not the manager's connection.
        self.assertEqual(rows, [bytes([12, 0, 0, 0, 10, 0, 0, 9, 0x0D, 0x3D, 0, 0, 198, 51, 100, 66, 0x11, 0x5C, 0, 0])])

    def isolated(self):
        w = FakeWindows(self)
        w.isolate(MGR, RUN, "60")
        return w

    def test_tick(self):
        w = self.isolated()
        w.tick()
        self.assertEqual((len(w.results()), w.get("awake")), (1, 5))
        w.rules.popitem()
        w.tick()
        self.assertEqual((len(w.rules), len(w.results())), (RULES, 1), "a removed rule is back")
        w.profiles["Public"] = "False"
        w.tick()
        self.assertEqual(w.profiles["Public"], "True")
        w.rules.clear(); w.fail.add("add")
        w.tick()
        self.assertEqual(w.said(), "release-host success isolation_lost")
        self.as_before(w)

    def test_tick_releases(self):
        for name, value, reason in [("expires_at", 1000, "expired"), ("awake", 60, "expired"), ("expires_at", "x", "state_lost"), ("minutes", None, "state_lost"),
                                    ("awake", -1, "state_lost"), ("phase", "?", "state_lost"), ("phase", "applying", "interrupted"), ("phase", "releasing", "released")]:
            w = self.isolated()
            w.put(name, value)
            w.tick()
            self.assertEqual((w.said(), w.results()[-1]["nixguard"]["run"]), (f"release-host success {reason}", RUN), (name, value))
            self.as_before(w, (name, value))

    def test_died_while_extending(self):
        w = self.isolated()
        good = w.get("rules.json")
        w.put("previous.json", good); w.put("rules.json", [dict(good[0])]); w.put("phase", "extending")
        w.tick()
        self.assertEqual((w.get("rules.json"), w.get("phase"), len(w.rules)), (good, "isolated", RULES))

    def test_isolate_after_one_that_died(self):
        w = self.isolated()
        w.put("phase", "applying")
        w.isolate(MGR, RUN, "60")
        self.assertEqual((w.said(), len(w.rules)), ("isolate-host success isolated", RULES))

    def test_release_without_state_or_input(self):
        w = self.isolated()
        shutil.rmtree(w.state)
        w.release(mode="--local")
        self.assertEqual(w.said(), "release-host success released")
        self.as_before(w)
        w = self.isolated()
        w.release(raw="")
        self.assertEqual(w.said(), "release-host failure no_input")
        w.release(raw="not json\n")
        self.assertEqual(w.said(), "release-host success released")
        self.as_before(w)

    def test_lock(self):
        w = self.isolated()
        lock = w.rel.take_lock(0)
        self.assertEqual(w.tick(), 0)
        self.assertEqual(w.get("awake"), 0, "a tick does not wait")
        w.release(RUN)
        self.assertEqual(w.said(), "release-host failure busy")
        w.isolate(MGR, RUN, "60")
        self.assertEqual(w.said(), "isolate-host failure busy")
        lock.close()
        w.release(RUN)
        self.as_before(w)


@unittest.skipUnless(PWSH, "PowerShell 7 (pwsh) is not installed")
class PowerShellText(unittest.TestCase):
    """The fixed scripts, run by a real PowerShell against stub cmdlets that print or return what Windows would."""

    def pwsh(self, stubs, script, value=None):
        env = dict(os.environ, NIXGUARD_AR_INPUT=json.dumps(value))
        proc = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", stubs + "; " + script], capture_output=True, text=True, env=env, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return [line for line in proc.stdout.splitlines() if line.strip()]

    def test_add(self):
        rel, iso = load("nixguard-release-host"), load("nixguard-isolate-host")
        rules = [dict(r, name=f"NixGuard Isolate 00-{i}") for i, r in enumerate(iso.build_rules([ipaddress.ip_address(MGR)], []), 1)]
        stub = ("function New-NetFirewallRule { param($Name, $DisplayName, $Group, $Description, $PolicyStore, $Direction, $Action, $Profile, $Enabled, $Protocol, "
                "[string[]]$RemoteAddress, [string[]]$RemotePort, [string[]]$LocalPort, [string[]]$IcmpType) [Console]::WriteLine((ConvertTo-Json -Compress $PSBoundParameters)) }; "
                "function New-Object { param($ComObject) if ($ComObject -eq 'HNetCfg.FWRule') { [pscustomobject]@{ Name = ''; Grouping = ''; Description = ''; Protocol = 0; RemoteAddresses = ''; Direction = 0; Action = 1; Profiles = 0; Enabled = $false } } "
                "else { $r = [pscustomobject]@{}; $r | Add-Member ScriptMethod Add { param($c) [Console]::WriteLine((ConvertTo-Json -Compress $c)) }; [pscustomobject]@{ Rules = $r } } }")
        made = [json.loads(line) for line in self.pwsh(stub, rel.PS_ADD, rules)]
        self.assertEqual(len(made), RULES)
        made, others = made[:15], made[15:]
        self.assertEqual([o["Name"] for o in others], [name for rule in rules[15:] for name in rel.rule_names(rule)])
        self.assertEqual({(o["Grouping"], o["Action"], o["Profiles"], o["Enabled"], o["RemoteAddresses"]) for o in others},
                         {("NixGuard Isolate", 0, 0x7fffffff, True, ",".join(rules[15]["remote"]))})
        self.assertEqual({(o["Direction"], o["Protocol"]) for o in others}, {(d, p) for d in (1, 2) for p in range(256) if p not in (1, 6, 17, 58)})
        self.assertTrue(others[0]["Direction"] == 2 and others[-1]["Direction"] == 1)
        for rule, got in zip(rules, made):
            self.assertEqual((got["Name"], got["Group"], got["Action"], got["Profile"], got["Direction"], got["Protocol"], got["RemoteAddress"]),
                             (rule["name"], "NixGuard Isolate", "Block", "Any", rule["direction"], rule["protocol"], rule["remote"]))
            for ours, theirs in (("remote_ports", "RemotePort"), ("local_ports", "LocalPort"), ("icmp_types", "IcmpType")):
                self.assertEqual(got.get(theirs), rule.get(ours))

    def test_remove(self):
        rel = load("nixguard-release-host")
        stubs = ("function Get-NetFirewallRule { param($PolicyStore, $Group, $ErrorAction) foreach ($n in 'a', 'b', 'c') { [pscustomobject]@{ Name = '{id}'; DisplayName = $n } } }; "
                 "function Remove-NetFirewallRule { param([Parameter(ValueFromPipeline)]$InputObject) process { [Console]::WriteLine($InputObject.DisplayName) } }")
        self.assertEqual(self.pwsh(stubs, rel.PS_REMOVE, []), ["a", "b", "c"])
        self.assertEqual(self.pwsh(stubs, rel.PS_REMOVE, ["b"]), ["a", "c"])
        self.assertEqual(self.pwsh(stubs.replace("foreach ($n in 'a', 'b', 'c')", "foreach ($n in @())"), rel.PS_REMOVE, []), [])

    def test_profiles(self):
        rel = load("nixguard-release-host")
        stub = "function Set-NetFirewallProfile { param($PolicyStore, $Name, $Enabled) [Console]::WriteLine($Name + '=' + $Enabled) }"
        self.assertEqual(self.pwsh(stub, rel.PS_PROFILES, {"Private": "NotConfigured", "Domain": "False"}), ["Domain=False", "Private=NotConfigured"])

    COMMON = ("function Get-Service { param($Name) [pscustomobject]@{ Status = 'Running' } }; "
              "function Get-NetFirewallProfile { param($PolicyStore) foreach ($n in 'Domain', 'Private', 'Public') { [pscustomobject]@{ Name = $n; Enabled = $(if ($n -eq 'Public') { 'False' } else { 'True' }); AllowLocalFirewallRules = 'NotConfigured' } } }; "
              "function Get-CimInstance { param($Namespace, $ClassName, $Filter) if ($ClassName -eq 'FirewallProduct') { [pscustomobject]@{ displayName = 'Acme Firewall' } } else { [pscustomobject]@{ DHCPServer = '10.0.0.1' }; [pscustomobject]@{ DHCPServer = $null } } }; ")

    def test_read(self):
        w = FakeWindows(self)
        stubs = self.COMMON + "function Get-NetFirewallRule { param($PolicyStore, $Group) [pscustomobject]@{ Name = '{id}'; DisplayName = 'one'; Enabled = 'True'; Action = 'Block' }; if ($PolicyStore -eq 'PersistentStore') { [pscustomobject]@{ Name = '{id}'; DisplayName = 'two'; Enabled = 'False'; Action = 'Block' } } }"
        out = "\n".join(self.pwsh(stubs, w.rel.PS_READ))
        with mock.patch.object(w.rel, "powershell", return_value=out):
            state = w.rel.read_firewall()
        self.assertEqual(state, {"service": True, "active": {"Domain": True, "Private": True, "Public": False}, "saved": {"Domain": "True", "Private": "True", "Public": "False"},
                                 "local_rules": True, "policy": False, "other_firewall": True, "rules": ["one", "two"], "active_rules": ["one"]})

    def test_host(self):
        w = FakeWindows(self)
        stubs = self.COMMON + ("function Get-Process { param($Name) [pscustomobject]@{ Id = 77 } }; "
                               "function Get-NetTCPConnection { param($State) [pscustomobject]@{ LocalAddress = '10.0.0.9'; LocalPort = 50123; RemoteAddress = '203.0.113.10'; RemotePort = 1514; OwningProcess = 77 }; [pscustomobject]@{ LocalAddress = 'fe80::9%4'; LocalPort = 5; RemoteAddress = 'fe80::1%4'; RemotePort = 6; OwningProcess = 8 } }; "
                               "function Get-NetIPAddress { [pscustomobject]@{ IPAddress = '10.0.0.9' } }; function Get-NetRoute { param($DestinationPrefix) [pscustomobject]@{ NextHop = '10.0.0.254' } }")
        out = "\n".join(self.pwsh(stubs, w.iso.PS_HOST))
        with mock.patch.object(w.iso.subprocess, "run", return_value=mock.Mock(returncode=0, stdout=out.encode())):
            host = w.iso.read_host()
        ip = ipaddress.ip_address
        self.assertEqual((host["peers"], host["local"], host["dhcp"], host["service"], host["other_firewall"]), ([(ip(MGR), 1514)], [ip("10.0.0.9")], [ip("10.0.0.1"), ip("10.0.0.254")], True, True))
        self.assertEqual(host["open"], [(ip("10.0.0.9"), 50123, ip(MGR), 1514), (ip("fe80::9"), 5, ip("fe80::1"), 6)])


if __name__ == "__main__":
    unittest.main()
