"""Every SCA policy in sca/ must load: Wazuh skips a policy whose YAML does not parse, so none of its checks would run.
A "\\s" inside a double-quoted YAML string is such an error (sca_soc2_linux.yml had four until 2026-12-19).

Run: python3 -m unittest discover -s tests -p "test_*.py"   (needs PyYAML; skipped without it)
"""
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import fake_macos as fm  # noqa: E402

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

    def test_soc2_windows_sign_in_checks_match_no_translated_word(self):
        # "net accounts" and "auditpol /get" print the words of the Windows display language: matching the English ones
        # failed every other computer. Each check matches only what its own command prints; see tests/real/windows-policy.ps1
        # in nixguard-agent-setup for a run on a real Windows.
        checks = {c["id"]: c for c in yaml.safe_load((SCA / "sca_soc2_windows.yml").read_text())["checks"]}
        for check_id, word in ((3003, "min-password-length="), (3004, "lockout-threshold="), (3005, "logon-success-and-failure-audited")):
            with self.subTest(check=check_id):
                [rule] = checks[check_id]["rules"]
                command, _, patterns = rule.partition(" -> ")
                self.assertTrue(command.startswith('c:powershell.exe -NoProfile -NonInteractive -Command "'), rule)
                self.assertNotRegex(command, r"net(\.exe)? accounts|auditpol(\.exe)? /get")
                self.assertIn(f"'{word}'", command)
                for pattern in patterns.split(" && "):
                    self.assertTrue(pattern[2:].startswith("^" + word), pattern)

    def test_soc2_linux_ssh_protocol_reads_what_sshd_runs_with(self):
        checks = {c["id"]: c for c in yaml.safe_load((SCA / "sca_soc2_linux.yml").read_text())["checks"]}
        # OpenSSH 7.4+ has no Protocol option, so a "Protocol 2" line in sshd_config is no test of anything.
        self.assertEqual(checks[2001]["rules"], [
            "c:sshd -T -> r:^port\\s+\\d+",
            "not c:sshd -T -> r:^protocol\\s+1|^protocol\\s+2,1",
        ])
        self.assertEqual(checks[2001]["condition"], "all")


def w_strtok(command):
    """Wazuh's own splitting of a command (string_op.c): spaces split outside double quotes, a backslash keeps the next
    character, and single quotes mean nothing."""
    words, word, quoting, i = [], None, False, 0
    while i < len(command):
        ch = command[i]
        if ch == " " and not quoting:
            if word is not None:
                words.append(word)
            word = None
        elif ch == '"':
            word, quoting = word or "", not quoting
        else:
            if ch == "\\":
                i += 1
                ch = command[i]
            word = (word or "") + ch
        i += 1
    return words + ([word] if word is not None else [])


MACOS_PATH = "PATH=/usr/bin:/bin:/usr/sbin:/sbin; "


def scan_macos(mac):
    """Runs every check of the macOS policy as Wazuh's SCA does, against the fake commands: {check id: result}."""
    doc = yaml.safe_load((SCA / "sca_soc2_macos.yml").read_text())
    with tempfile.TemporaryDirectory() as fakes:
        fm.write_fakes(mac, fakes)

        def rule_result(rule):  # True, False or None (not applicable), as wm_sca_read_command
            command, pattern = rule[2:].split(" -> ")
            argv = w_strtok(command)
            if argv[0] == "sh":
                assert argv[2].startswith(MACOS_PATH), rule
                argv[2] = argv[2].replace(MACOS_PATH, f"PATH={fakes}:/usr/bin:/bin; ", 1)
            else:
                argv[0] = f"{fakes}/{pathlib.PurePath(argv[0]).name}"
            done = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True)
            if done.returncode == 127:
                return None
            # In Wazuh's own regex flavour \\s is a space only.
            regex = re.compile(pattern[2:].replace("\\s", " "))
            return any(regex.search(line) for line in done.stdout.splitlines())

        results = {}
        for c in [{**doc["requirements"], "id": "requirements"}] + doc["checks"]:
            got = [rule_result(r) for r in c["rules"]]
            if c["condition"] == "any":
                result = True if True in got else None if None in got else False
            else:
                result = False if False in got else None if None in got else True
            results[c["id"]] = {True: "passed", False: "failed", None: "not applicable"}[result]
        return results


@unittest.skipIf(yaml is None, "PyYAML not installed")
class MacosSoc2(unittest.TestCase):
    IDS = list(range(4001, 4015))

    def expect(self, check, result, change, base=fm.GOOD):
        """The Mac in `base` with `change` (None removes an answer) gives `result` for `check`."""
        mac = {k: v for k, v in {**base, **change}.items() if v is not None}
        with self.subTest(check=check, change=change):
            self.assertEqual(scan_macos(mac)[check], result)

    def test_policy_id_is_a_baseline_the_app_reads(self):
        doc = yaml.safe_load((SCA / "sca_soc2_macos.yml").read_text())
        self.assertRegex(doc["policy"]["id"], r"^nixguard_soc2_[a-z0-9_]+$")
        self.assertEqual([c["id"] for c in doc["checks"]], self.IDS)
        for c in doc["checks"]:
            for field in ("title", "description", "rationale", "remediation"):
                self.assertTrue(c[field], (c["id"], field))
            self.assertTrue(c["compliance"][0]["tsc"])

    def test_no_check_id_is_used_twice_across_policies(self):
        ids = [c["id"] for f in SCA.glob("*.yml") for c in yaml.safe_load(f.read_text())["checks"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_well_set_up_mac_passes_every_check(self):
        self.assertEqual(scan_macos(fm.GOOD), {i: "passed" for i in ["requirements"] + self.IDS})

    def test_badly_set_up_mac_fails_every_check(self):
        self.assertEqual(scan_macos(fm.BAD), {"requirements": "passed", **{i: "failed" for i in self.IDS}})

    def test_nothing_passes_when_nothing_can_be_read(self):
        broken = {k: (1, "Operation not permitted") for k in fm.GOOD}
        for domain, keys in (("com.apple.SoftwareUpdate", fm.SOFTWARE_UPDATE), ("com.apple.MCX", ("EnableGuestAccount", "DisableGuestAccount")),
                             ("com.apple.loginwindow", ("autoLoginUser", "GuestEnabled", "com.apple.login.mcx.DisableAutoLoginClient"))):
            broken.update({fm.pref(domain, k): (1, "Operation not permitted") for k in keys})
        self.assertNotIn("passed", scan_macos(broken).values())

    def test_values_from_a_configuration_profile_win(self):
        su, lw, mcx = "com.apple.SoftwareUpdate", "com.apple.loginwindow", "com.apple.MCX"
        on = {fm.pref(su, k, managed=True): (0, "1") for k in fm.SOFTWARE_UPDATE}
        self.expect(4005, "passed", on, fm.BAD)
        self.expect(4006, "passed", on, fm.BAD)
        self.expect(4005, "failed", {fm.pref(su, "AutomaticDownload", managed=True): (0, "0")})
        self.expect(4006, "failed", {fm.pref(su, "CriticalUpdateInstall", managed=True): (0, "0")})
        self.expect(4002, "passed", {fm.pref("com.apple.security.firewall", "EnableFirewall", managed=True): (0, "1")}, fm.BAD)
        self.expect(4008, "passed", {fm.pref(lw, "com.apple.login.mcx.DisableAutoLoginClient", managed=True): (0, "1")}, fm.BAD)
        self.expect(4009, "passed", {fm.pref(mcx, "DisableGuestAccount", managed=True): (0, "1")}, fm.BAD)
        self.expect(4009, "failed", {fm.pref(mcx, k, managed=True): (0, "1") for k in ("EnableGuestAccount", "DisableGuestAccount")})
        self.expect(4013, "passed", {fm.pref("com.apple.timed", "TMAutomaticTimeOnlyEnabled", managed=True): (0, "1")}, fm.BAD)
        self.expect(4005, "passed", {fm.ddm("automaticallyDownload"): (0, "1")}, fm.BAD)
        self.expect(4006, "passed", {fm.ddm("automaticallyInstallSystemAndSecurityUpdates"): (0, "1")}, fm.BAD)
        # Any other declared value is not one Apple documents, and the local settings no longer decide: never passed.
        for value in ("0", "2"):
            self.expect(4005, "not applicable", {fm.ddm("automaticallyDownload"): (0, value)})
            self.expect(4006, "not applicable", {fm.ddm("automaticallyInstallSystemAndSecurityUpdates"): (0, value)})

    def test_what_the_hardening_fixes_write_passes(self):
        # nixguard-harden.sh on macOS: mac-auto-updates and mac-guest-off write these; the others change what 4001-4003 read.
        fixed = {fm.pref("com.apple.SoftwareUpdate", k): (0, "1") for k in fm.SOFTWARE_UPDATE}
        self.expect(4005, "passed", fixed, fm.BAD)
        self.expect(4006, "passed", fixed, fm.BAD)
        self.expect(4009, "passed", {fm.pref("com.apple.loginwindow", "GuestEnabled"): (0, "0")}, fm.BAD)

    def test_firewall_filevault_and_sip_wording(self):
        self.expect(4002, "passed", {"socketfilterfw --getglobalstate": (0, "Firewall is blocking all non-essential incoming connections. (State = 2)")})
        self.expect(4001, "failed", {"fdesetup status": (0, "FileVault is Off.\nDeferred enablement appears to be active for user 'jane'.")})
        for text in ("unknown (Custom Configuration).\n\nConfiguration:\n\tApple Internal: disabled", "enabled (Custom Configuration)."):
            self.expect(4004, "failed", {"csrutil status": (0, f"System Integrity Protection status: {text}")})

    def test_screen_lock(self):
        lock = "sysadminctl -screenLock status"
        for delay, result in (("5 seconds", "passed"), ("300 seconds", "passed"), ("900 seconds", "failed"), ("28800 seconds", "failed")):
            self.expect(4007, result, {lock: (0, f"2026-12-21 10:00:00.524 sysadminctl[1:2] screenLock delay is {delay}")})
        # At the login window, or with an answer it does not know: not applicable, never passed or failed.
        for user in ("root", "_mbsetupuser"):
            self.expect(4007, "not applicable", {"stat -f %Su /dev/console": (0, user)})
        self.expect(4007, "not applicable", {lock: (1, "Operation is not permitted")})
        # A profile answers with nobody signed in, for the computer or for the user.
        saver = {fm.pref("com.apple.screensaver", "askForPassword", managed=True): (0, "1")}
        delay = fm.pref("com.apple.screensaver", "askForPasswordDelay", managed=True)
        self.expect(4007, "passed", {**saver, delay: (0, "5"), "stat -f %Su /dev/console": (0, "root")})
        self.expect(4007, "failed", {**saver, delay: (0, "2147483647")}, fm.BAD)
        self.expect(4007, "failed", saver, fm.BAD)  # no delay in the profile: the person's own setting decides
        self.expect(4007, "passed", {fm.pref("jane/com.apple.screensaver", k, managed=True): (0, v)
                                     for k, v in (("askForPassword", "1"), ("askForPasswordDelay", "0"))}, fm.BAD)

    def test_sharing_services(self):
        listing = "launchctl print-disabled system"
        for check, label, group in ((4010, "com.openssh.sshd", "com.apple.access_ssh"), (4011, "com.apple.screensharing", "com.apple.access_screensharing"),
                                    (4012, "com.apple.AEServer", None)):
            never_used = "\n".join(line for line in fm.LAUNCHD_OFF.splitlines() if label not in line)
            self.expect(check, "passed", {listing: (0, never_used)})
            self.expect(check, "failed", {listing: (0, never_used), f"launchctl print system/{label}": (0, f"system/{label} = {{")})
            self.expect(check, "failed", {listing: (0, fm.LAUNCHD_OFF.replace(f'"{label}" => disabled', f'"{label}" => enabled'))})
            self.expect(check, "failed", {listing: (0, "")})
            if group:
                self.expect(check, "passed", {f"dscl . -read /Groups/{group} RecordName": (0, f"RecordName: {group}")}, fm.BAD)
                self.expect(check, "failed", {f"dscl . -read /Groups/{group}-disabled RecordName": (0, f"RecordName: {group}-disabled")}, fm.BAD)

    def test_supported_macos_follows_the_calendar(self):
        for year, month, version, result in (
            ("26", "12", "27.2.1", "passed"), ("26", "12", "15.8.4", "passed"), ("26", "12", "14.8.9", "failed"),
            ("26", "10", "14.8.9", "passed"), ("27", "08", "15.8.9", "passed"), ("27", "11", "15.8.9", "failed"),
            ("27", "11", "26.9", "passed"), ("28", "01", "15.8.9", "failed"), ("26", "12", "", "failed"),
        ):
            self.expect(4014, result, {"sw_vers -productVersion": (0, version), "date +%y": (0, year), "date +%m": (0, month)})

    def test_linux_does_not_meet_the_requirements(self):
        self.assertNotEqual(scan_macos({})["requirements"], "passed")


MAC = SCA.parent / "mac"


class MacosSoc2Install(unittest.TestCase):
    """The --soc2 step of the setup script and the refresh in the update script, with /Library/Ossec in a temp folder and
    fake curl, chown, install and id."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.ossec, self.bin = self.root / "Ossec", self.root / "bin"
        self.sca = self.ossec / "ruleset/sca"
        self.policy = self.sca / "sca_soc2_macos.yml"
        for d in (self.sca, self.ossec / "active-response/bin", self.bin):
            d.mkdir(parents=True)
        self.fake("chown", 'echo "chown $1" >> "$CALLS"')
        self.fake("id", "echo 0")
        self.fake("install", 'echo "install $1 $2 $3 $4 $5 $6" >> "$CALLS"; cp "$7" "$8" && chmod "$2" "$8"')

    def fake(self, name, body):
        (self.bin / name).write_text(f"#!/bin/bash\n{body}\n")
        (self.bin / name).chmod(0o755)

    def curl(self, policy):
        """curl gives a script for *.sh and runs `policy` for the SOC 2 policy; the file to write is $out."""
        self.fake("curl", 'while [ $# -gt 1 ]; do if [ "$1" = -o ]; then out=$2; fi; shift; done\n'
                  f'case "$1" in *.sh) echo "true" > "$out";; */main/sca/sca_soc2_macos.yml) {policy};; *) exit 22;; esac')

    def run_script(self, script):
        env = {"PATH": f"{self.bin}:/usr/bin:/bin", "CALLS": str(self.root / "calls")}
        return subprocess.run(["bash", "-c", script.replace("/Library/Ossec", str(self.ossec))], env=env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def setup_step(self):
        text = (MAC / "agent-automatic-setup.sh").read_text()
        self.assertIn('if [ "$SOC2" = true ]; then\n    install_soc2_policy\nfi', text)
        url = re.search(r'^SOC2_POLICY_URL=.*$', text, re.M).group()
        function = re.search(r"^install_soc2_policy\(\) \{\n.*?^\}$", text, re.M | re.S).group()
        patient = re.search(r"^WAITED=0\npatient\(\) \{.*?^\}$", text, re.M | re.S).group()
        # Waiting only moves bash's own clock on, so the test does not take the minutes the setup may.
        sleep = "sleep() { SECONDS=$((SECONDS + $1)); }"
        # The setup's own error handling: a failure that reaches the trap removes the agent.
        return self.run_script(f"set -e\nset -E\ntrap 'echo AGENT-REMOVED' ERR\n{sleep}\n{patient}\n{url}\n{function}\ninstall_soc2_policy\necho setup-goes-on\necho waited $SECONDS")

    def calls(self):
        return (self.root / "calls").read_text()

    def test_setup_installs_the_policy(self):
        self.curl(f'cp "{SCA}/sca_soc2_macos.yml" "$out"')
        out = self.setup_step().stdout
        self.assertIn("setup-goes-on", out)
        self.assertEqual(self.policy.read_text(), (SCA / "sca_soc2_macos.yml").read_text())
        self.assertEqual(self.policy.stat().st_mode & 0o777, 0o640)
        self.assertIn("chown root:wazuh", self.calls())
        self.assertEqual([f.name for f in self.sca.iterdir()], ["sca_soc2_macos.yml"])

    def test_setup_waits_for_a_busy_server(self):
        self.curl(f'echo try >> "$CALLS"; [ "$(grep -c try "$CALLS")" -ge 5 ] || exit 22; cp "{SCA}/sca_soc2_macos.yml" "$out"')
        out = self.setup_step().stdout
        self.assertEqual(out.count("Trying again in"), 4)
        self.assertIn("Installed the NixGuard SOC 2 policy.", out)
        self.assertEqual(self.policy.read_text(), (SCA / "sca_soc2_macos.yml").read_text())

    def test_setup_stops_waiting_after_four_minutes(self):
        self.curl("exit 22")
        out = self.setup_step().stdout
        waited = int(re.search(r"^waited (\d+)$", out, re.M).group(1))
        self.assertGreater(waited, 120)
        self.assertLessEqual(waited, 245)
        self.assertIn("setup-goes-on", out)

    def test_setup_goes_on_when_the_policy_cannot_be_installed(self):
        for failure in ("exit 22", 'printf "policy" > "$out"; exit 18', 'echo "<html>proxy login</html>" > "$out"'):
            with self.subTest(failure=failure):
                self.curl(failure)
                out = self.setup_step().stdout
                self.assertIn("WARNING: could not install the SOC 2 policy.", out)
                self.assertIn("setup-goes-on", out)
                self.assertNotIn("AGENT-REMOVED", out)
                self.assertEqual(list(self.sca.iterdir()), [])
        self.sca.rmdir()
        out = self.setup_step().stdout
        self.assertIn("setup-goes-on", out)
        self.assertNotIn("AGENT-REMOVED", out)

    def update(self):
        done = self.run_script((MAC / "update-active-response.sh").read_text())
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertIn("scripts are up to date", done.stdout)
        return done.stdout

    def test_update_refreshes_the_policy_only_where_installed(self):
        self.curl('echo "policy:" > "$out"')
        self.update()
        self.assertFalse(self.policy.exists())
        self.policy.write_text("old")
        self.update()
        self.assertEqual(self.policy.read_text(), "policy:\n")
        self.assertIn("install -m 640 -o root -g wazuh", self.calls())
        self.curl("exit 22")
        self.assertIn("WARNING: could not update the SOC 2 checks", self.update())
        self.assertEqual(self.policy.read_text(), "policy:\n")

    def test_update_makes_an_enrolled_mac_report_its_results(self):
        self.curl("exit 22")
        conf, location = self.ossec / "etc/ossec.conf", "<location>" + str(self.ossec) + "/logs/active-responses.log</location>"
        conf.parent.mkdir()
        before = "<ossec_config>\n  <client/>\n</ossec_config>\n"
        conf.write_text(before)
        (self.ossec / "bin").mkdir()

        def agent(logcollector):
            for name, body in (("wazuh-logcollector", logcollector), ("wazuh-control", 'echo "control $1" >> "$CALLS"')):
                (self.ossec / "bin" / name).write_text(f"#!/bin/bash\n{body}\n")
                (self.ossec / "bin" / name).chmod(0o755)

        agent("exit 1") # the agent refuses the new configuration: the old one goes back
        done = self.run_script((MAC / "update-active-response.sh").read_text())
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("it is as it was", done.stdout)
        self.assertEqual(conf.read_text(), before)
        agent("exit 0")
        self.update()
        self.update()
        self.assertEqual(conf.read_text().count(location), 1)
        self.assertTrue(conf.read_text().startswith(before))
        self.assertEqual(self.calls().count("control restart"), 2) # once to go back, once for the change, none after that
        self.assertEqual([f.name for f in conf.parent.iterdir()], ["ossec.conf"])


if __name__ == "__main__":
    unittest.main()
