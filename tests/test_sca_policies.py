"""Every SCA policy in sca/ must load: Wazuh skips a policy whose YAML does not parse, so none of its checks would run.
A "\\s" inside a double-quoted YAML string is such an error (sca_soc2_linux.yml had four until 2026-12-19).

Run: python3 -m unittest discover -s tests -p "test_*.py"   (needs PyYAML; skipped without it)
"""
import pathlib
import re
import unittest

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

SCA = pathlib.Path(__file__).resolve().parent.parent / "sca"

# Wazuh runs a "c:" command without a shell (checked on a Wazuh 4.14.1 SCA scan, 2026-12-19): a pipe, redirect, "&&",
# ";", glob or "$()" is passed to the program as a plain argument, so the rule never tests what it says. Such a command
# must be one sh -c "..." whose whole script is the one double-quoted argument (a quote inside it is escaped: \").
SHELL_ONLY = re.compile(r"[|&;<>()$`*?\[\]{}~\\]")
WRAPPED = re.compile(r'^sh -c "(?:[^"\\]|\\.)+"$')
# After "->" Wazuh reads "&&" as joining patterns, so "&& c:..." is a pattern that never matches, not a second rule.
CHAINED_RULE = re.compile(r"&&\s*(not\s+\S|[cfdp]:)")


def shell_problems(rule):
    """What is wrong with one SCA rule when Wazuh runs it on Linux or macOS; empty when nothing is."""
    body = rule[4:] if rule.startswith("not ") else rule
    if not body.startswith("c:"):
        return []
    command, _, patterns = body[2:].partition(" -> ")
    problems = []
    if command.startswith("sh -c "):
        if not WRAPPED.match(command):
            problems.append("sh -c script is not one double-quoted argument")
    elif SHELL_ONLY.search(command):
        problems.append(f"shell character {SHELL_ONLY.search(command).group()!r} outside sh -c")
    if CHAINED_RULE.search(patterns):
        problems.append("a second rule after '&&' is read as a pattern")
    return problems


def shell_policies():
    # The Windows policy runs cmd.exe / PowerShell commands, not sh; everything else here runs on Linux or macOS.
    return [f for f in sorted(SCA.glob("*.yml")) if "windows" not in f.name]


def windows_policies():
    return [f for f in sorted(SCA.glob("*.yml")) if "windows" in f.name]


# The rule types Wazuh 4.14.1 knows (wm_sca_get_value in wm_sca.c): file, directory, process, registry, command. Any
# other, such as "a:", is "Invalid rule format" and Wazuh skips the whole policy.
RULE_TYPE = re.compile(r"^(not )?[fdprc]:")
# A numeric pattern is "n:<regex with one (\d+)> compare <op> <number>"; "n:0" is not one.
NUMERIC = re.compile(r"^n:.*\(\\d\+\).* compare (<=|>=|==|!=|<|>) -?\d+$")


def pattern_problems(rule):
    """What is wrong with the type or the patterns of one SCA rule on any OS; empty when nothing is."""
    problems = []
    if not RULE_TYPE.match(rule):
        return ["unknown rule type"]
    body = rule[4:] if rule.startswith("not ") else rule
    _, _, patterns = body[2:].partition(" -> ")
    if CHAINED_RULE.search(patterns):
        problems.append("a second rule after '&&' is read as a pattern")
    for minterm in patterns.split(" && "):
        minterm = minterm.lstrip("!")
        if minterm.startswith("n:") and not NUMERIC.match(minterm):
            problems.append(f"numeric pattern without (\\d+) and compare: {minterm!r}")
        # SCA reads a command that prints nothing as "not found", whatever the pattern, so "r:^$" can never pass.
        if body.startswith("c:") and minterm == "r:^$":
            problems.append("r:^$ never matches a command's output")
    return problems


# Windows: Wazuh starts a "c:" command with CreateProcess, no shell (wm_exec.c), after expanding %NAME% in the whole
# rule (ExpandEnvironmentStrings). A pipe, "&&", ";", a redirect or "$" means something only to PowerShell or cmd, so
# it must be inside one powershell -Command "..." (or cmd /c "...") argument; a bare "powershell.exe" starts a shell
# that waits for input. "%" is PowerShell's ForEach-Object, and Wazuh would expand it first: never use it.
WIN_SHELL_ONLY = re.compile(r"[|&;<>$`]")
POWERSHELL = re.compile(r'^powershell(\.exe)? (-\w+ )*-(c|command) "[^"]+"$', re.I)
CMD = re.compile(r'^cmd(\.exe)? /c "[^"]+"$', re.I)


def windows_command_problems(rule):
    """What is wrong with one "c:" rule when Wazuh runs it on Windows; empty when nothing is."""
    body = rule[4:] if rule.startswith("not ") else rule
    if not body.startswith("c:"):
        return []
    command, _, _ = body[2:].partition(" -> ")
    problems = []
    if re.match(r"^powershell(\.exe)?\b", command, re.I):
        if not POWERSHELL.match(command):
            problems.append('PowerShell script is not one -Command "..." argument')
    elif re.match(r"^cmd(\.exe)?\b", command, re.I):
        if not CMD.match(command):
            problems.append('cmd script is not one /c "..." argument')
    elif WIN_SHELL_ONLY.search(command):
        problems.append(f"shell character {WIN_SHELL_ONLY.search(command).group()!r} outside PowerShell or cmd")
    if "%" in re.sub(r"%[A-Za-z_][A-Za-z0-9_]*%", "", command):
        problems.append("'%' is expanded by Wazuh before the command runs")
    return problems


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

    def test_command_rules_only_use_the_shell_inside_sh_c(self):
        for f in shell_policies():
            for c in yaml.safe_load(f.read_text())["checks"]:
                for rule in c["rules"]:
                    with self.subTest(policy=f.name, check=c["id"], rule=rule):
                        self.assertEqual(shell_problems(rule), [])

    def test_shell_problems_catches_the_old_rules(self):
        bad = [
            "c:which getent -> r:getent && not c:getent shadow | cut -d: -f2 | grep -q '^$'",
            "c:which systemctl -> r:systemctl && c:systemctl is-active auditd -> r:^active",
            "c:getent shadow | grep -q x -> r:x",
            "not c:cat /etc/*.conf -> r:x",
            "c:echo $(id -u) -> r:^0",
            "c:test -f /etc/x && echo y -> r:y",
            "c:ls > /tmp/x -> r:x",
            'c:sh -c "a | b" "c" -> r:x',
        ]
        for rule in bad:
            with self.subTest(rule=rule):
                self.assertNotEqual(shell_problems(rule), [])
        good = [
            "c:ufw status -> r:^Status:\\s+active",
            "c:sshd -T -> r:^kexalgorithms\\s+mlkem768x25519-sha256|^kexalgorithms\\s+sntrup761x25519-sha512",
            'not c:sh -c "ssh-keygen -lf /etc/ssh/ssh_host_rsa_key.pub 2>/dev/null" -> n:^(\\d+) compare < 3072',
            "c:net.exe accounts -> n:^Lockout threshold:\\s+(\\d+) compare > 0 && r:x",
            "f:/etc/login.defs -> n:^PASS_MIN_LEN\\s+(\\d+) compare >= 8",
        ]
        for rule in good:
            with self.subTest(rule=rule):
                self.assertEqual(shell_problems(rule), [])

    def test_soc2_linux_checks_that_wazuh_rejected_or_never_ran(self):
        checks = {c["id"]: c for c in yaml.safe_load((SCA / "sca_soc2_linux.yml").read_text())["checks"]}
        # Every rule has a type Wazuh knows: one "a:" rule made Wazuh 4.14.1 skip the whole policy.
        for c in checks.values():
            for rule in c["rules"]:
                self.assertRegex(rule, r"^(not )?[fdprc]:", (c["id"], rule))
        self.assertEqual(checks[2005]["rules"], [
            "c:sh -c \"grep -q '^[^:+-][^:]*::' /etc/shadow; test $? -eq 1 && echo no-empty-passwords\" -> r:^no-empty-passwords$"])
        self.assertEqual(checks[2006]["rules"], ["c:systemctl is-active auditd -> r:^active$"])
        self.assertTrue(checks[2007]["rules"][0].endswith('&& echo fim-on" -> r:^fim-on$'))
        self.assertEqual(checks[2007]["condition"], "all")

    def test_every_rule_has_a_known_type_and_patterns_wazuh_can_match(self):
        for f in sorted(SCA.glob("*.yml")):
            for c in yaml.safe_load(f.read_text())["checks"]:
                for rule in c["rules"]:
                    with self.subTest(policy=f.name, check=c["id"], rule=rule):
                        self.assertEqual(pattern_problems(rule), [])

    def test_pattern_problems_catches_the_old_rules(self):
        bad = [
            "a:syscheck.disabled -> n:0",
            "c:powershell.exe -> n:0 && c:powershell -c \"Get-NetFirewallProfile\" -> r:^$",
            "c:which getent -> r:getent && not c:getent shadow",
            "c:foo -> r:^$",
            "c:net.exe accounts -> n:^Lockout threshold:\\s+\\d+",
        ]
        for rule in bad:
            with self.subTest(rule=rule):
                self.assertNotEqual(pattern_problems(rule), [])
        good = [
            "c:net.exe accounts -> n:^Minimum password length:\\s+(\\d+) compare >= 8",
            'r:HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile -> EnableFirewall -> 1',
            "d:/etc/sudoers.d -> r:\\. -> r:^Defaults\\s+logfile=\"",
            "not c:sshd -T -> r:^protocol\\s+1|^protocol\\s+2,1",
            "f:/etc/x -> !r:^# && r:y",
        ]
        for rule in good:
            with self.subTest(rule=rule):
                self.assertEqual(pattern_problems(rule), [])

    def test_windows_command_rules_run_without_a_shell(self):
        files = windows_policies()
        self.assertTrue(files)
        for f in files:
            for c in yaml.safe_load(f.read_text())["checks"]:
                for rule in c["rules"]:
                    with self.subTest(policy=f.name, check=c["id"], rule=rule):
                        self.assertEqual(windows_command_problems(rule), [])

    def test_windows_command_problems_catches_the_old_rules(self):
        bad = [
            "c:powershell.exe -> n:0 && c:powershell -c \"(Get-WindowsFeature -Name Telnet-Client).InstallState\" -> r:^Removed$",
            "c:powershell Get-Service | Where-Object Status -> r:x",
            'c:powershell -c "Get-Process" | findstr x -> r:x',
            "c:netsh advfirewall show allprofiles | findstr State -> r:ON",
            'c:powershell -c "1..3 | % { $_ }" -> r:x',
            "c:cmd /c dir C:\\ && echo y -> r:y",
        ]
        for rule in bad:
            with self.subTest(rule=rule):
                self.assertNotEqual(windows_command_problems(rule), [])
        good = [
            'c:reg query "HKLM\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp" /v UserAuthentication -> r:x',
            "c:net.exe accounts -> n:^Lockout threshold:\\s+(\\d+) compare > 0",
            'c:auditpol.exe /get /subcategory:"Logon" -> r:Success and Failure',
            'c:powershell.exe -NoProfile -NonInteractive -Command "if ($true) { \'x\' }" -> r:^x$',
            'c:cmd.exe /c "echo %SystemRoot%" -> r:x',
        ]
        for rule in good:
            with self.subTest(rule=rule):
                self.assertEqual(windows_command_problems(rule), [])

    def test_soc2_windows_firewall_and_telnet_run_one_powershell_command(self):
        checks = {c["id"]: c for c in yaml.safe_load((SCA / "sca_soc2_windows.yml").read_text())["checks"]}
        for check_id, word in ((3002, "firewall-on-all-profiles"), (3006, "telnet-client-absent")):
            with self.subTest(check=check_id):
                [rule] = checks[check_id]["rules"]
                self.assertEqual(checks[check_id]["condition"], "all")
                self.assertTrue(rule.startswith('c:powershell.exe -NoProfile -NonInteractive -Command "'), rule)
                self.assertTrue(rule.endswith(f"{{ '{word}' }}\" -> r:^{word}$"), rule)
                self.assertIn("-ErrorAction Stop", rule)
        # The active store holds the profiles as Group Policy leaves them; the default store has only local settings.
        self.assertIn("Get-NetFirewallProfile -PolicyStore ActiveStore", checks[3002]["rules"][0])
        self.assertIn("Win32_OptionalFeature", checks[3006]["rules"][0])

    def test_soc2_linux_ssh_protocol_reads_what_sshd_runs_with(self):
        checks = {c["id"]: c for c in yaml.safe_load((SCA / "sca_soc2_linux.yml").read_text())["checks"]}
        # OpenSSH 7.4+ has no Protocol option, so a "Protocol 2" line in sshd_config is no test of anything.
        self.assertEqual(checks[2001]["rules"], [
            "c:sshd -T -> r:^port\\s+\\d+",
            "not c:sshd -T -> r:^protocol\\s+1|^protocol\\s+2,1",
        ])
        self.assertEqual(checks[2001]["condition"], "all")


if __name__ == "__main__":
    unittest.main()
