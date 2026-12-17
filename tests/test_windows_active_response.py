# Unit checks for windows/active-response/nixguard-remediate.py (IP block), nixguard-unblock-ip.py and
# nixguard-encryption.py, runnable on any OS: subprocess.run is replaced by a fake netsh (rules kept in memory) or a fake
# PowerShell and manage-bde (a drive state kept in memory), and the log goes to a temp file.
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
RESULT_LINE = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} active-response/bin/nixguard-(remediate|unblock-ip|encryption): (\{.*\})$")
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


if __name__ == "__main__":
    unittest.main()
