"""Run with python3 tests/check-policies.test.py."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


CHECKER = Path(__file__).resolve().with_name("check_policies.py")
CHECK = """  - id: 42
    title: Example
    description: Read the setting
    rationale: Prevent mistakes
    remediation: Enable the setting
    compliance:
      - tsc: ["CC1"]
    condition: all
    rules:
      - 'c:example -> r:^(on|off)$'
"""
POLICY = "checks:\n" + CHECK


class PolicyTests(unittest.TestCase):
    def scan(self, files, expected):
        with tempfile.TemporaryDirectory() as folder:
            for name, contents in files.items():
                (Path(folder) / name).write_text(contents, encoding="utf-8")
            result = subprocess.run([sys.executable, str(CHECKER), "."], cwd=folder,
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, int(bool(expected)), result.stdout + result.stderr)
            self.assertEqual(result.stderr, "")
            lines = result.stdout.splitlines()
            self.assertEqual(len(lines), len(expected) + 1, lines)
            self.assertEqual(lines[-1], f"Files checked: {len(files)}. Problems found: {len(expected)}.")
            for line, (name, number, message) in zip(lines, expected):
                self.assertTrue(line.startswith(f"{name}:{number}: "), line)
                self.assertIn(message, line)
            self.assertEqual({p.name: p.read_text(encoding="utf-8") for p in Path(folder).iterdir()}, files)

    def pair(self, good, bad, line, problem, system="linux"):
        name = f"example_{system}.yml"
        self.scan({name: good}, [])
        self.scan({name: bad}, [(name, line, problem)])

    def test_duplicate_in_one_file(self):
        self.pair(POLICY + CHECK.replace("42", "43"), POLICY + CHECK, 12,
                  "duplicate check id 42 (first used at example_linux.yml:2)")

    def test_duplicate_across_files(self):
        files = {"a.yml": POLICY, "b.yaml": POLICY.replace("42", "43")}
        self.scan(files, [])
        files["b.yaml"] = POLICY.replace("42", "'42'")
        self.scan(files, [("b.yaml", 2, "duplicate check id 42 (first used at a.yml:2)")])

    def test_missing_or_blank_text(self):
        for line, field in enumerate(("title", "description", "rationale", "remediation"), 3):
            original = POLICY.splitlines(keepends=True)[line - 1]
            blank = (f"    {field}: '  '\n", line)
            for replacement, where in ([blank] if field == "rationale" else [("", 2), blank]):
                with self.subTest(field=field, line=where):
                    self.pair(POLICY, POLICY.replace(original, replacement), where, f"missing {field}")

    def test_rationale_can_be_left_out(self):
        self.scan({"example_linux.yml": POLICY.replace("    rationale: Prevent mistakes\n", "")}, [])

    def test_the_policies_in_this_repository(self):
        result = subprocess.run([sys.executable, str(CHECKER)], cwd=CHECKER.parents[1], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_missing_rules(self):
        listed = POLICY[POLICY.index("    rules:"):]
        for bad, line in (("", 2), ("    rules: []\n", 10), ("    rules:\n", 10), ("    rules: 'c:example'\n", 10)):
            with self.subTest(rules=bad):
                self.pair(POLICY, POLICY.replace(listed, bad), line, "no list of rules")

    def test_missing_id(self):
        for bad in ("id: null", "id: ' '", "other: 42"):
            with self.subTest(id=bad):
                self.pair(POLICY, POLICY.replace("id: 42", bad), 2, "check has no id")

    def test_unknown_kind(self):
        self.pair(POLICY, POLICY.replace("c:example", "not a:example"), 11, "unknown rule kind")

    def test_condition(self):
        for good, bad in (("all", "every"), ("any", "ALL"), ("none", "null"), ("all", "' all '")):
            with self.subTest(condition=bad):
                self.pair(POLICY.replace("all", good), POLICY.replace("all", bad), 9, "condition must be")

    def test_unclosed_expressions(self):
        for good, bad in ((r"r:\[(on|off)\]", "r:(on|off"),
                          (r"r:end\\", "r:end\\"),
                          (r"r:^a && !r:[xy]", "r:^a && !r:[xy"),
                          (r"n:(\d+) compare > 1", r"n:(\d+ compare > 1"),
                          (r"r:\. -> r:^[(]", r"r:\. -> r:^[")):
            with self.subTest(pattern=bad):
                base = POLICY.replace("c:example", "not d:/etc/example")
                self.pair(base.replace("r:^(on|off)$", good), base.replace("r:^(on|off)$", bad),
                          11, "regular expression")

    def test_empty_compliance(self):
        for empty in ("", "null", "[]", "[null]", "['   ']", "''", '["CC1", ""]'):
            with self.subTest(empty=empty):
                self.pair(POLICY, POLICY.replace('["CC1"]', empty), 8, "compliance entry tsc has no value")
        self.pair(POLICY, POLICY.replace('tsc: ["CC1"]', '{}'), 8, "compliance entry has no value")

    def test_other_system_paths(self):
        for system, good, bad in (
            ("linux", "f:/etc/shadow", r"f:C:\Windows\file"),
            ("linux", "not p:example", "not d:/Library/Preferences"),
            ("macos", "c:/usr/bin/example /Library/Preferences", "c:cat /proc/version"),
            ("macos", "f:/etc/hosts", r"r:HKEY_LOCAL_MACHINE\Software"),
            ("windows", r"r:HKEY_LOCAL_MACHINE\Software", "f:/etc/hosts"),
            ("windows", "f:C:/Users/Public/test", "f:/var/log/example"),
            ("windows", r"c:reg query HKLM\System /v Example", "c:cat /System/Library/test"),
        ):
            with self.subTest(system=system, path=bad):
                self.pair(POLICY.replace("c:example", good), POLICY.replace("c:example", bad),
                          11, "path for another system", system)

    def test_path_in_output_is_not_a_target(self):
        good = "policy: {id: sample_linux_v1}\n" + POLICY.replace("r:^(on|off)$", "r:/Library/")
        self.scan({"example.yml": good}, [])
        self.scan({"example.yml": good.replace("c:example", "c:cat /Library/file")},
                  [("example.yml", 12, "path for another system")])

    def test_broken_yaml_does_not_hide_other_findings(self):
        self.scan({"a.yml": "checks:\n  - id: ]\n", "b.yml": POLICY.replace("all", "each")},
                  [("a.yml", 2, "YAML"), ("b.yml", 9, "condition must be")])

    def test_requirements_and_multiple_findings(self):
        good = "requirements:\n  condition: all\n  rules: ['c:example']\n" + POLICY
        bad = good.replace("condition: all", "condition: other").replace("['c:", "['x:")
        self.scan({"linux.yml": good}, [])
        self.scan({"linux.yml": bad}, [("linux.yml", 2, "condition must be"),
                                      ("linux.yml", 3, "unknown rule kind"),
                                      ("linux.yml", 12, "condition must be")])


if __name__ == "__main__":
    unittest.main()
