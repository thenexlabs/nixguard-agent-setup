# Unit checks for windows/active-response/nixguard-remediate.py (IP block), nixguard-unblock-ip.py,
# nixguard-encryption.py and nixguard-protection.py, runnable on any OS: subprocess.run is replaced by a fake netsh
# (rules kept in memory) or a fake PowerShell and manage-bde (a drive or protection state kept in memory), and the log
# goes to a temp file.
# Run: python3 -m unittest discover -s tests -p "test_*.py"
import importlib.util
import io
import json
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULT_LINE = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} active-response/bin/nixguard-(remediate|unblock-ip|encryption|protection): (\{.*\})$")
RUN = "ngr-0123456789abcdef0123"


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), os.path.join(ROOT, "windows", "active-response", f"{name}.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeNetsh:
    def __init__(self, rules=(), add_works=True):
        self.rules = list(rules)
        self.calls = []
        self.add_works = add_works

    def __call__(self, args, **_):
        self.calls.append(args)
        assert args[:3] == ["netsh", "advfirewall", "firewall"], args
        name = next(a[5:] for a in args if a.startswith("name="))
        verb = args[3]
        code = 0
        if verb == "show":
            code = 0 if name in self.rules else 1
        elif verb == "add" and self.add_works:
            self.rules.append(name)
        elif verb == "delete":
            code = 0 if name in self.rules else 1
            self.rules = [r for r in self.rules if r != name]
        return mock.Mock(returncode=code, stdout=b"", stderr=b"")


class Base(unittest.TestCase):
    def run_script(self, name, extra_args, netsh, env=None):
        module = load(name)
        log = tempfile.NamedTemporaryFile(delete=False)
        log.close()
        self.addCleanup(os.unlink, log.name)
        module.LOG_FILE = log.name
        stdin = io.StringIO(json.dumps({"version": 1, "command": "add", "parameters": {"extra_args": extra_args}}) + "\n")
        with mock.patch.object(module.subprocess, "run", netsh), mock.patch.object(sys, "stdin", stdin), \
                mock.patch.dict(os.environ, env or {}):
            module.main()
        with open(log.name) as f:
            results = [json.loads(m.group(2)) for m in map(RESULT_LINE.match, f.read().splitlines()) if m]
        return results[-1] if results else None


class Block(Base):
    def test_block_reads_the_rule_back(self):
        netsh = FakeNetsh()
        r = self.run_script("nixguard-remediate", ["203.0.113.7", RUN], netsh)
        self.assertEqual(r["nixguard"], {"action": "block-ip", "target": "203.0.113.7", "run": RUN, "result": "success", "reason": "blocked"})
        self.assertEqual(r["command"], "add")
        self.assertEqual(netsh.rules, ["NixGuard Block 203.0.113.7"])

    def test_block_already_in_place(self):
        netsh = FakeNetsh(["NixGuard Block 203.0.113.7"])
        r = self.run_script("nixguard-remediate", ["203.0.113.7", RUN], netsh)
        self.assertEqual(r["nixguard"]["reason"], "already-blocked")
        self.assertEqual(netsh.rules, ["NixGuard Block 203.0.113.7"])

    def test_block_failure_is_reported(self):
        r = self.run_script("nixguard-remediate", ["203.0.113.7", RUN], FakeNetsh(add_works=False))
        self.assertEqual((r["nixguard"]["result"], r["nixguard"]["reason"]), ("failure", "netsh-failed"))

    def test_bad_run_id_is_dropped(self):
        for bad in ["ngr-XYZ", "ngr-0123456789abcdef\"}", "$(id)", 5]:
            r = self.run_script("nixguard-remediate", ["203.0.113.7", bad], FakeNetsh())
            self.assertEqual(r["nixguard"]["run"], "")


class Unblock(Base):
    def test_unblock_removes_the_named_rule(self):
        netsh = FakeNetsh(["NixGuard Block 203.0.113.7", "NixGuard Block 203.0.113.70", "Other rule"])
        r = self.run_script("nixguard-unblock-ip", ["203.0.113.7", RUN], netsh)
        self.assertEqual(r["nixguard"], {"action": "unblock-ip", "target": "203.0.113.7", "run": RUN, "result": "success", "reason": "unblocked"})
        self.assertEqual(r["command"], "delete")
        self.assertEqual(netsh.rules, ["NixGuard Block 203.0.113.70", "Other rule"])

    def test_unblock_when_not_blocked(self):
        r = self.run_script("nixguard-unblock-ip", ["203.0.113.7", RUN], FakeNetsh())
        self.assertEqual(r["nixguard"]["reason"], "not-blocked")

    def test_unblock_refuses_anything_but_ipv4(self):
        for bad in ["203.0.113.7 dir=out", "203.0.113.7\" name=x", "any", "203.0.113.256", "", "2001:db8::1", ["203.0.113.7"], None]:
            netsh = FakeNetsh(["NixGuard Block 203.0.113.7"])
            r = self.run_script("nixguard-unblock-ip", [bad, RUN], netsh)
            self.assertEqual((r["nixguard"]["result"], r["nixguard"]["reason"], r["nixguard"]["target"]), ("failure", "invalid-target", ""), bad)
            self.assertEqual(netsh.calls, [], bad)


POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
MANAGE_BDE = [r"C:\Windows\System32\manage-bde.exe", "-protectors", "-enable", "C:"]
WINDOWS = {"SystemDrive": "C:", "SystemRoot": r"C:\Windows"}


class FakeDrive:
    """Stands in for powershell.exe (prints the state JSON) and manage-bde.exe (turns protection on if enable_works)."""

    def __init__(self, protection="Off", volume="FullyEncrypted", recovery=True, source="wmi", enable_works=True):
        self.state = {"source": source, "protection": protection, "volume": volume, "recovery_password": recovery}
        self.enable_works = enable_works
        self.calls = []
        self.drives_read = []

    def __call__(self, args, **kwargs):
        self.calls.append(args)
        if args[0] == POWERSHELL:
            self.assertions(args, kwargs)
            self.drives_read.append(kwargs["env"]["NIXGUARD_AR_DRIVE"])
            return mock.Mock(returncode=0, stdout=(json.dumps(self.state) + "\r\n").encode(), stderr=b"")
        assert args == MANAGE_BDE, args
        if self.enable_works:
            self.state["protection"] = "On"
        return mock.Mock(returncode=0, stdout=b"", stderr=b"")

    @staticmethod
    def assertions(args, kwargs):
        assert args[1:6] == ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"], args
        assert len(args) == 7 and "\n" not in args[6] and '"' not in args[6], "the script is one fixed line"
        assert "RecoveryPassword" in args[6] and "NIXGUARD_AR_DRIVE" in args[6]
        assert "-RecoveryPassword" not in args[6] and ".RecoveryPassword" not in args[6], "never reads a key"


class Encryption(Base):
    def run_enc(self, extra_args, drive, env=WINDOWS):
        return self.run_script("nixguard-encryption", extra_args, drive, env)

    def test_check_protected(self):
        drive = FakeDrive(protection="On")
        r = self.run_enc(["check", RUN], drive)
        self.assertEqual(r["command"], "add")
        self.assertEqual(r["parameters"], {"program": "nixguard-encryption"})
        self.assertEqual(r["nixguard"], {"action": "encryption", "target": "check", "run": RUN, "result": "success",
                                         "reason": "protected", "protection": "on", "volume": "fully-encrypted",
                                         "recovery_key": "present", "drive": "C:"})
        self.assertEqual(drive.drives_read, ["C:"])
        self.assertEqual(len(drive.calls), 1)

    def test_check_no_recovery_key(self):
        r = self.run_enc(["check", RUN], FakeDrive(protection="On", recovery=False, source="bitlocker_module"))
        self.assertEqual((r["nixguard"]["result"], r["nixguard"]["reason"], r["nixguard"]["recovery_key"]), ("failure", "no-recovery-key", "missing"))

    def test_check_protection_off(self):
        r = self.run_enc(["check", RUN], FakeDrive(protection="Off"))
        self.assertEqual((r["nixguard"]["result"], r["nixguard"]["reason"], r["nixguard"]["protection"]), ("failure", "protection-off", "off"))

    def test_check_other_states(self):
        for kwargs, reason in [({"volume": "EncryptionInProgress"}, "encrypting"), ({"volume": "EncryptionPaused"}, "encrypting"),
                               ({"volume": "FullyDecrypted", "recovery": None}, "not-encrypted"),
                               ({"source": "none", "protection": "Unknown", "volume": "Unknown", "recovery": None}, "no-encryption-support")]:
            r = self.run_enc(["check", RUN], FakeDrive(**kwargs))
            self.assertEqual((r["nixguard"]["result"], r["nixguard"]["reason"]), ("failure", reason), kwargs)

    def test_resume_resumes(self):
        drive = FakeDrive(protection="Off")
        r = self.run_enc(["resume", RUN], drive)
        self.assertEqual(r["nixguard"], {"action": "encryption", "target": "resume", "run": RUN, "result": "success",
                                         "reason": "resumed", "protection": "on", "volume": "fully-encrypted",
                                         "recovery_key": "present", "drive": "C:"})
        self.assertEqual([c for c in drive.calls if c[0] != POWERSHELL], [MANAGE_BDE])
        self.assertEqual(drive.drives_read, ["C:", "C:"], "the state is read back after manage-bde")

    def test_resume_already_on(self):
        drive = FakeDrive(protection="On")
        r = self.run_enc(["resume", RUN], drive)
        self.assertEqual((r["nixguard"]["result"], r["nixguard"]["reason"]), ("success", "already-on"))
        self.assertNotIn(MANAGE_BDE, drive.calls)

    def test_resume_refuses_when_not_encrypted(self):
        for volume in ["FullyDecrypted", "EncryptionInProgress", "DecryptionInProgress", "Unknown"]:
            drive = FakeDrive(protection="Off", volume=volume)
            r = self.run_enc(["resume", RUN], drive)
            self.assertEqual((r["nixguard"]["result"], r["nixguard"]["reason"]), ("failure", "not-encrypted"), volume)
            self.assertNotIn(MANAGE_BDE, drive.calls, volume)

    def test_resume_refuses_without_a_recovery_password(self):
        for recovery in [False, None]:
            drive = FakeDrive(protection="Off", recovery=recovery)
            r = self.run_enc(["resume", RUN], drive)
            self.assertEqual((r["nixguard"]["result"], r["nixguard"]["reason"]), ("failure", "no-recovery-key"), recovery)
            self.assertNotIn(MANAGE_BDE, drive.calls, recovery)

    def test_resume_not_in_effect(self):
        drive = FakeDrive(protection="Off", enable_works=False)
        r = self.run_enc(["resume", RUN], drive)
        self.assertEqual((r["nixguard"]["result"], r["nixguard"]["reason"], r["nixguard"]["protection"]), ("failure", "not-in-effect", "off"))
        self.assertIn(MANAGE_BDE, drive.calls)

    def test_invalid_operation(self):
        for bad in ["off", "disable", "resume C:", "check; manage-bde -off C:", "", None, ["check"], 1]:
            drive = FakeDrive()
            r = self.run_enc([bad, RUN], drive)
            self.assertEqual((r["nixguard"]["result"], r["nixguard"]["reason"], r["nixguard"]["target"]), ("failure", "invalid-operation", ""), bad)
            self.assertEqual(drive.calls, [], bad)

    def test_bad_run_id_is_dropped(self):
        for bad in ["ngr-XYZ", "ngr-0123456789abcdef\"}", "$(id)", 5]:
            r = self.run_enc(["check", bad], FakeDrive(protection="On"))
            self.assertEqual(r["nixguard"]["run"], "")
            self.assertEqual(r["nixguard"]["reason"], "protected")

    def test_bad_system_drive(self):
        for bad in ["", "c:", "C:\\", "CD:", "C: & del", "\\\\server\\share"]:
            drive = FakeDrive()
            r = self.run_enc(["resume", RUN], drive, {"SystemDrive": bad, "SystemRoot": r"C:\Windows"})
            self.assertEqual((r["nixguard"]["result"], r["nixguard"]["reason"], r["nixguard"]["drive"]), ("failure", "error", ""), bad)
            self.assertEqual(drive.calls, [], bad)

    def test_unreadable_state_is_an_error(self):
        def broken(args, **_):
            return mock.Mock(returncode=1, stdout=b"", stderr=b"boom")
        r = self.run_enc(["check", RUN], broken)
        self.assertEqual((r["nixguard"]["result"], r["nixguard"]["reason"], r["nixguard"]["protection"]), ("failure", "error", "unknown"))

    def test_every_reason_is_a_plain_word(self):
        with open(os.path.join(ROOT, "windows", "active-response", "nixguard-encryption.py")) as f:
            source = f.read()
        reasons = set(re.findall(r'"(?:success|failure)", "([^"]+)"', source))
        self.assertTrue(reasons)
        for reason in reasons:
            self.assertRegex(reason, r"^[a-z]+(-[a-z]+)*$")


DEFENDER_ON = "$ErrorActionPreference = 'Stop'; Set-MpPreference -DisableRealtimeMonitoring $false"
FIREWALL_ON = "$ErrorActionPreference = 'Stop'; Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True"


class FakeProtection:
    """Stands in for powershell.exe: prints the protection state for the read script, and applies the two changes."""

    def __init__(self, defender_works=True, firewall_works=True, unreadable=False, **state):
        self.state = {"rtp": True, "mode": "Normal", "tamper": False, "av_enabled": True, "defender_policy": False,
                      "fw_domain": True, "fw_private": True, "fw_public": True, "fw_policy_domain": False,
                      "fw_policy_private": False, "fw_policy_public": False, "other_av": False, "other_fw": False}
        self.state.update(state)
        self.defender_works, self.firewall_works, self.unreadable = defender_works, firewall_works, unreadable
        self.calls = []

    def changes(self):
        return [c[6] for c in self.calls if c[6] in (DEFENDER_ON, FIREWALL_ON)]

    def reads(self):
        return [c for c in self.calls if c[6] not in (DEFENDER_ON, FIREWALL_ON)]

    def __call__(self, args, **kwargs):
        self.calls.append(args)
        assert args[0] == POWERSHELL, args
        assert args[1:6] == ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"], args
        assert len(args) == 7 and "\n" not in args[6] and '"' not in args[6], "each script is one fixed line"
        assert "shell" not in kwargs, "never through a shell"
        command = args[6]
        if command == DEFENDER_ON:
            if self.defender_works:
                self.state["rtp"] = True
            return mock.Mock(returncode=0, stdout=b"", stderr=b"")
        if command == FIREWALL_ON:
            if self.firewall_works:
                self.state.update(fw_domain=True, fw_private=True, fw_public=True)
            return mock.Mock(returncode=0, stdout=b"", stderr=b"")
        # The read script only reads: no Set-, Disable-, Remove-, Stop- or New- cmdlet, no -Enabled.
        assert not re.search(r"\b(?:Set|Disable|Enable|Remove|Stop|New)-[A-Z]|-Enabled", command), command
        assert "ActiveStore" in command and "AMRunningMode" in command and "IsTamperProtected" in command
        if self.unreadable:
            return mock.Mock(returncode=1, stdout=b"", stderr=b"boom")
        return mock.Mock(returncode=0, stdout=(json.dumps(self.state) + "\r\n").encode(), stderr=b"")


class Protection(Base):
    def run_prot(self, extra_args, fake, platform="win32"):
        with mock.patch.object(sys, "platform", platform):
            return self.run_script("nixguard-protection", extra_args, fake, WINDOWS)

    def outcome(self, r):
        return r["nixguard"]["result"], r["nixguard"]["reason"]

    def test_check_protected(self):
        fake = FakeProtection()
        r = self.run_prot(["check", RUN], fake)
        self.assertEqual(r["command"], "add")
        self.assertEqual(r["parameters"], {"program": "nixguard-protection"})
        self.assertEqual(r["nixguard"], {"action": "protection", "target": "check", "run": RUN, "result": "success",
                                         "reason": "protected", "defender": "on", "defender_mode": "active",
                                         "tamper_protection": "off", "defender_policy": "no", "other_antivirus": "no",
                                         "firewall": "on", "firewall_off": "", "firewall_policy": "no",
                                         "other_firewall": "no"})
        self.assertEqual(fake.changes(), [])

    def test_check_reports_what_is_off(self):
        for state, reason in [({"rtp": False}, "defender-off"),
                              ({"fw_public": False}, "firewall-off"),
                              ({"rtp": False, "fw_domain": False, "fw_private": False, "fw_public": False}, "defender-and-firewall-off"),
                              ({"rtp": None, "mode": None}, "defender-unavailable"),
                              ({"fw_domain": None, "fw_private": None, "fw_public": None}, "firewall-unavailable"),
                              ({"rtp": False, "mode": "Passive Mode", "other_av": None}, "defender-passive")]:
            fake = FakeProtection(**state)
            r = self.run_prot(["check", RUN], fake)
            self.assertEqual(self.outcome(r), ("failure", reason), state)
            self.assertEqual(fake.changes(), [], state)

    def test_check_another_antivirus_counts(self):
        r = self.run_prot(["check", RUN], FakeProtection(rtp=False, mode="Passive Mode", other_av=True))
        self.assertEqual(self.outcome(r), ("success", "other-antivirus"))
        self.assertEqual((r["nixguard"]["defender"], r["nixguard"]["defender_mode"], r["nixguard"]["other_antivirus"]), ("off", "passive", "yes"))

    def test_firewall_fields(self):
        r = self.run_prot(["check", RUN], FakeProtection(fw_private=False, fw_public=False, fw_policy_public=True))
        self.assertEqual((r["nixguard"]["firewall"], r["nixguard"]["firewall_off"], r["nixguard"]["firewall_policy"]),
                         ("partial", "private,public", "yes"))

    def test_defender_on_turns_it_on(self):
        fake = FakeProtection(rtp=False)
        r = self.run_prot(["defender-on", RUN], fake)
        self.assertEqual(self.outcome(r), ("success", "turned-on"))
        self.assertEqual((r["nixguard"]["target"], r["nixguard"]["defender"]), ("defender-on", "on"))
        self.assertEqual(fake.changes(), [DEFENDER_ON])
        self.assertEqual(len(fake.reads()), 2, "the state is read back after the change")

    def test_defender_on_already_on(self):
        fake = FakeProtection()
        self.assertEqual(self.outcome(self.run_prot(["defender-on", RUN], fake)), ("success", "already-on"))
        self.assertEqual(fake.changes(), [])

    def test_defender_on_refusals(self):
        for state, reason in [({"mode": "Passive Mode", "other_av": True}, "defender-passive"),
                              ({"mode": "SxS Passive Mode"}, "defender-passive"),
                              ({"mode": "EDR Block Mode"}, "defender-passive"),
                              ({"rtp": None, "mode": None}, "defender-unavailable"),
                              ({"av_enabled": False}, "defender-unavailable"),
                              ({"mode": "Not running"}, "defender-unavailable"),
                              ({"defender_policy": True}, "managed-by-policy"),
                              ({"tamper": True}, "tamper-protection")]:
            fake = FakeProtection(**{"rtp": False, **state})
            r = self.run_prot(["defender-on", RUN], fake)
            self.assertEqual(self.outcome(r), ("failure", reason), state)
            self.assertEqual(fake.changes(), [], state)

    def test_defender_on_not_in_effect(self):
        fake = FakeProtection(rtp=False, defender_works=False)
        r = self.run_prot(["defender-on", RUN], fake)
        self.assertEqual(self.outcome(r), ("failure", "not-in-effect"))
        self.assertEqual((fake.changes(), r["nixguard"]["defender"]), ([DEFENDER_ON], "off"))

    def test_firewall_on_turns_it_on(self):
        fake = FakeProtection(fw_private=False, fw_public=False)
        r = self.run_prot(["firewall-on", RUN], fake)
        self.assertEqual(self.outcome(r), ("success", "turned-on"))
        self.assertEqual((r["nixguard"]["firewall"], r["nixguard"]["firewall_off"]), ("on", ""))
        self.assertEqual(fake.changes(), [FIREWALL_ON])
        self.assertEqual(len(fake.reads()), 2)

    def test_firewall_on_leaves_defender_alone(self):
        fake = FakeProtection(rtp=False, fw_public=False)
        r = self.run_prot(["firewall-on", RUN], fake)
        self.assertEqual(self.outcome(r), ("success", "turned-on"))
        self.assertEqual((fake.changes(), r["nixguard"]["defender"]), ([FIREWALL_ON], "off"))

    def test_firewall_on_already_on(self):
        fake = FakeProtection(rtp=False)
        self.assertEqual(self.outcome(self.run_prot(["firewall-on", RUN], fake)), ("success", "already-on"))
        self.assertEqual(fake.changes(), [])

    def test_firewall_on_refusals(self):
        for state, reason in [({"fw_public": None}, "firewall-unavailable"),
                              ({"fw_public": False, "fw_policy_public": True}, "managed-by-policy"),
                              ({"fw_domain": False, "other_fw": True}, "other-firewall")]:
            fake = FakeProtection(**state)
            r = self.run_prot(["firewall-on", RUN], fake)
            self.assertEqual(self.outcome(r), ("failure", reason), state)
            self.assertEqual(fake.changes(), [], state)

    def test_firewall_policy_on_a_profile_that_is_on_does_not_block(self):
        fake = FakeProtection(fw_domain=False, fw_policy_public=True)
        self.assertEqual(self.outcome(self.run_prot(["firewall-on", RUN], fake)), ("success", "turned-on"))

    def test_firewall_on_not_in_effect(self):
        fake = FakeProtection(fw_domain=False, firewall_works=False)
        r = self.run_prot(["firewall-on", RUN], fake)
        self.assertEqual(self.outcome(r), ("failure", "not-in-effect"))
        self.assertEqual(r["nixguard"]["firewall_off"], "domain")

    def test_invalid_operation(self):
        for bad in ["defender-off", "firewall-off", "off", "disable", "check; Set-MpPreference -DisableRealtimeMonitoring $true",
                    "Defender-On", "", None, ["check"], 1]:
            fake = FakeProtection()
            r = self.run_prot([bad, RUN], fake)
            self.assertEqual((r["nixguard"]["result"], r["nixguard"]["reason"], r["nixguard"]["target"]), ("failure", "invalid-operation", ""), bad)
            self.assertEqual(fake.calls, [], bad)

    def test_not_windows(self):
        for op in ["check", "defender-on", "firewall-on"]:
            fake = FakeProtection(rtp=False)
            r = self.run_prot([op, RUN], fake, platform="linux")
            self.assertEqual(self.outcome(r), ("failure", "not-windows"), op)
            self.assertEqual(fake.calls, [], op)

    def test_bad_run_id_is_dropped(self):
        for bad in ["ngr-XYZ", "ngr-0123456789abcdef\"}", "$(id)", 5]:
            r = self.run_prot(["check", bad], FakeProtection())
            self.assertEqual((r["nixguard"]["run"], r["nixguard"]["reason"]), ("", "protected"))

    def test_unreadable_state_is_an_error(self):
        fake = FakeProtection(rtp=False, unreadable=True)
        r = self.run_prot(["defender-on", RUN], fake)
        self.assertEqual((self.outcome(r), r["nixguard"]["defender"]), (("failure", "error"), "unknown"))
        self.assertEqual(fake.changes(), [])

    def test_never_turns_anything_off(self):
        module = load("nixguard-protection")
        self.assertEqual((module.PS_DEFENDER_ON, module.PS_FIREWALL_ON), (DEFENDER_ON, FIREWALL_ON))
        with open(os.path.join(ROOT, "windows", "active-response", "nixguard-protection.py")) as f:
            source = f.read()
        for bad in ("DisableRealtimeMonitoring $true", "-Enabled False", "netsh", "shell=True", "manage-bde"):
            self.assertNotIn(bad, source)

    def test_every_reason_is_a_plain_word(self):
        with open(os.path.join(ROOT, "windows", "active-response", "nixguard-protection.py")) as f:
            source = f.read()
        reasons = set(re.findall(r'"(?:success|failure)", "([^"]+)"', source)) | set(re.findall(r'return "([a-z-]+)"', source))
        self.assertGreaterEqual(len(reasons), 10)
        for reason in reasons:
            self.assertRegex(reason, r"^[a-z]+(-[a-z]+)*$")


if __name__ == "__main__":
    unittest.main()
