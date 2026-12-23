"""Checks the folders that the Windows setup tells the agent to skip. No Windows needed.
Run: python3 -m unittest tests.test_windows_fim_ignore"""
import os
import re
import unittest

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "windows", "agent-automatic-setup.ps1"), encoding="utf-8") as f:
    SETUP = f.read()
# Comments may hold examples; the patterns are the quoted texts with a Windows path in them.
CODE = "\n".join(line for line in SETUP.splitlines() if not line.lstrip().startswith("#"))
PATTERNS = [p for p in re.findall(r'"(\\[^"]*)"', CODE) if "ossec-agent" in p or ".git" in p]


class WindowsIgnore(unittest.TestCase):
    def test_no_pattern_ends_with_a_backslash(self):
        """The agent reads the "\\<" of "...\\</ignore>" as a plain "<": it cannot read its settings and does not start."""
        self.assertTrue(PATTERNS)
        for pattern in PATTERNS:
            self.assertFalse(pattern.endswith("\\"), pattern)

    def test_the_agents_programs_and_settings_stay_watched(self):
        for pattern in PATTERNS:
            for part in pattern.split("|"):
                for file in (r"\ossec-agent\ossec.conf", r"\ossec-agent\client.keys", r"\ossec-agent\wazuh-agent.exe",
                             r"\ossec-agent\active-response\bin\remove-threat.exe", r"\ossec-agent\shared\agent.conf",
                             r"\project\.git\hooks\pre-commit", r"\project\.git\config"):
                    self.assertFalse(file.endswith(part[:-1]) if part.endswith("$") else part in file, (part, file))


if __name__ == "__main__":
    unittest.main()
