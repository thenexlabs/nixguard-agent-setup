"""Checks mac/config/fim.conf, what NixGuard watches on a Mac, and how the setup adds it. No Mac needed; what the manager
really hears from one is in tests/real/mac_files_real.py. Run: python3 -m unittest tests.test_mac_fim_conf"""
import os
import re
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "mac")
with open(os.path.join(ROOT, "config", "fim.conf"), encoding="utf-8") as f:
    CONF = ET.fromstring(f.read())
with open(os.path.join(ROOT, "agent-automatic-setup.sh"), encoding="utf-8") as f:
    SETUP = f.read()
FOLDERS = CONF.findall("syscheck/directories")


def os_match(pattern, text):
    """Wazuh's simple matching, as `restrict` uses it: plain text, | between choices, $ for the end."""
    text = text.lower()
    return any(text.endswith(p[:-1]) if p.endswith("$") else p in text for p in pattern.lower().split("|"))


class FimConf(unittest.TestCase):
    def test_what_is_in_a_file_never_leaves_the_mac(self):
        for folder in FOLDERS:
            self.assertNotIn("report_changes", folder.attrib)

    def test_no_file_numbers(self):
        """With them, the agent reports files that did not change. The order counts: check_all turns them on again."""
        for folder in FOLDERS:
            self.assertEqual(folder.get("check_inode"), "no")
            self.assertLess(list(folder.attrib).index("check_all"), list(folder.attrib).index("check_inode"))
        line = re.search(r"^ *(perl -i -pe '.*check_inode.*') \"\$ossecConfPath\"$", SETUP, re.M).group(1)
        text = "<directories>/etc</directories>\n<directories check_all=\"yes\">/bin</directories>\n<directories check_all=\"yes\" check_inode=\"no\">/x</directories>\n"
        with tempfile.NamedTemporaryFile("w", suffix=".conf") as f:
            f.write(text)
            f.flush()
            subprocess.run(["sh", "-c", f'{line} "$0"', f.name], check=True)
            with open(f.name, encoding="utf-8") as changed:
                self.assertEqual([re.findall(r'\w+="\w+"', x) for x in changed.read().splitlines()],
                                 [['check_inode="no"'], ['check_all="yes"', 'check_inode="no"'], ['check_all="yes"', 'check_inode="no"']])

    def test_downloads_only_programs_and_what_carries_them(self):
        downloads = [d for d in FOLDERS if d.text.endswith("/Downloads")]
        self.assertEqual(len(downloads), 1)
        restrict = downloads[0].get("restrict")
        self.assertLessEqual(int(downloads[0].get("recursion_level")), 4)
        for name in ("a.dmg", "A.PKG", "x.zip", "x.app/Contents/MacOS/x", "install.command", "m.docm"):
            self.assertTrue(os_match(restrict, "/Users/a/Downloads/" + name), name)
        for name in ("a.pdf", "a.docx", "a.jpg", "a.dmg.txt", "p/.git/objects/ab/cd", "p/node_modules/x/index.js", "x.app/Contents/Info.plist"):
            self.assertFalse(os_match(restrict, "/Users/a/Downloads/" + name), name)

    def test_nothing_as_wide_as_a_home_folder(self):
        for folder in FOLDERS:
            for path in folder.text.split(","):
                self.assertNotIn(path.rstrip("/"), ("/", "/Users", "/Users/*", "/Users/*/Library", "/Library", "/Applications"))
                self.assertTrue("restrict" in folder.attrib or re.search(r"/Launch(Agents|Daemons)$|\.(json|toml)$", path), path)

    def test_the_list_of_start_up_items(self):
        command = CONF.find("localfile/command").text
        self.assertGreaterEqual(int(CONF.find("localfile/frequency").text), 600)
        self.assertEqual(CONF.find("localfile/alias").text, "nixguard-mac-persistence")
        with tempfile.TemporaryDirectory() as mac:
            for path in ("Library/LaunchAgents/b.plist", "Library/LaunchAgents/readme.txt", "Users/a/Library/LaunchAgents/a.plist"):
                os.makedirs(os.path.dirname(os.path.join(mac, path)), exist_ok=True)
                open(os.path.join(mac, path), "w").close()
            # /Library/LaunchDaemons is missing here: that must not stop the rest.
            out = subprocess.run(["sh", "-c", re.sub(r"(?<= )/(?=Library|Users)", mac + "/", command)], capture_output=True, text=True, check=True)
        self.assertEqual(out.stdout.split(), [mac + "/Library/LaunchAgents/b.plist", mac + "/Users/a/Library/LaunchAgents/a.plist"])
        self.assertEqual(out.stderr, "")

    def test_the_setup_downloads_a_file_that_exists(self):
        """It did not for months: every address under this repository's main must be a file here."""
        base = re.search(r'REPO_BASE_URL="([^"]*)"', SETUP).group(1)
        self.assertTrue(base.endswith("/main/mac"))
        paths = re.findall(r"\$\{REPO_BASE_URL\}/([\w./-]+\.\w+)", SETUP)
        self.assertIn("config/fim.conf", paths)
        for path in paths:
            self.assertTrue(os.path.isfile(os.path.join(ROOT, path)), path)


if __name__ == "__main__":
    unittest.main()
