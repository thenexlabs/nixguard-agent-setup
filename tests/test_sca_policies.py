"""Every SCA policy in sca/ must load: Wazuh skips a policy whose YAML does not parse, so none of its checks would run.
A "\\s" inside a double-quoted YAML string is such an error (sca_soc2_linux.yml had four until 2026-12-19).

Run: python3 -m unittest discover -s tests -p "test_*.py"   (needs PyYAML; skipped without it)
"""
import pathlib
import unittest

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

SCA = pathlib.Path(__file__).resolve().parent.parent / "sca"


@unittest.skipIf(yaml is None, "PyYAML not installed")
class ScaPolicies(unittest.TestCase):
    def test_every_policy_parses_with_unique_check_ids(self):
        files = sorted(SCA.glob("*.yml"))
        self.assertTrue(files)
        for f in files:
            with self.subTest(policy=f.name):
                doc = yaml.safe_load(f.read_text())
                self.assertEqual(doc["policy"]["file"], f.name)
                ids = [c["id"] for c in doc["checks"]]
                self.assertEqual(len(ids), len(set(ids)))
                for c in doc["checks"]:
                    self.assertIn(c["condition"], ("all", "any", "none"))
                    self.assertTrue(c["rules"] and all(isinstance(r, str) for r in c["rules"]))

    def test_soc2_linux_checks_the_hardening_fixes_make_pass(self):
        doc = yaml.safe_load((SCA / "sca_soc2_linux.yml").read_text())
        checks = {c["id"]: c for c in doc["checks"]}
        # host-firewall: ufw or firewalld, one rule each.
        self.assertEqual(checks[2003]["condition"], "any")
        self.assertEqual(checks[2003]["rules"], ["c:ufw status -> r:^Status:\\s+active", "c:firewall-cmd --state -> r:^running"])
        # auto-updates: one rule per package manager (apt, dnf-automatic, yum-cron, SUSE timers), condition "any". Wazuh
        # runs a command without a shell, so each rule runs its whole test in sh -c and matches the word it prints.
        self.assertEqual(checks[2008]["title"], "Automatic security updates are enabled")
        self.assertEqual(checks[2008]["condition"], "any")
        words = ["apt-auto-updates-on", "dnf-auto-updates-on", "yum-cron-on", "suse-auto-updates-on"]
        self.assertEqual(len(checks[2008]["rules"]), len(words))
        for rule, word in zip(checks[2008]["rules"], words):
            self.assertTrue(rule.startswith('c:sh -c "'), rule)
            self.assertTrue(rule.endswith(f'" -> r:^{word}$'), rule)
            self.assertIn(f"echo {word}", rule)


if __name__ == "__main__":
    unittest.main()
