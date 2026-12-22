#!/usr/bin/env python3
"""Loads the macOS SOC 2 policy into Wazuh's real SCA engine and scores it, with the fake macOS commands of
fake_macos.py: once on a Mac where everything is right (14 passed) and once where everything is wrong (14 failed), and
once with no macOS commands (the requirements keep the policy from running). Results are read from the manager's
database for its own agent (000).

Needs docker and a wazuh/wazuh-manager image; it only starts and removes containers it names itself.
Run: python3 tests/sca-macos-engine.test.py [image ...]        (default wazuh/wazuh-manager:4.14.1)
     DOCKER="sudo -n docker" python3 tests/sca-macos-engine.test.py wazuh/wazuh-manager:4.7.5
"""
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time

import fake_macos as fm

DOCKER = os.environ.get("DOCKER", "docker").split()
POLICY = pathlib.Path(__file__).resolve().parent.parent / "sca" / "sca_soc2_macos.yml"
POLICY_ID = "nixguard_soc2_macos_v1"
QUERY = f"""
import json, sqlite3
db = sqlite3.connect("file:/var/ossec/queue/db/000.db?mode=ro", uri=True)
rows = db.execute("select id, result from sca_check where policy_id = '{POLICY_ID}'").fetchall()
scan = db.execute("select pass, fail, invalid, score from sca_scan_info where policy_id = '{POLICY_ID}'").fetchall()
others = db.execute("select count(*) from sca_scan_info where policy_id != '{POLICY_ID}'").fetchone()[0]
print(json.dumps([dict(rows), scan, others]))
"""


def docker(*args, check=True):
    return subprocess.run([*DOCKER, *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=check).stdout


def scan(image, mac):
    """({check id: result}, [pass, fail, invalid, score], the SCA lines of ossec.log)"""
    name = f"nixguard-sca-macos-test-{os.getpid()}"
    docker("create", "--name", name, image)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o755)
            if mac is not None:
                # The calendar is real here, so 4014 is judged by the real date; stat, id and date keep their real
                # selves as "<name>.real" for everything the container itself asks.
                fm.write_fakes({k: v for k, v in mac.items() if not k.startswith("date ")}, tmp)
                docker("cp", f"{tmp}/.", f"{name}:/opt/fake-macos")
            docker("cp", str(POLICY), f"{name}:/var/ossec/ruleset/sca/{POLICY.name}")
            docker("start", name)
            install = "chown root:wazuh /var/ossec/ruleset/sca/%s; chmod 640 /var/ossec/ruleset/sca/%s; " % (POLICY.name, POLICY.name)
            if mac is not None:
                install += """mkdir -p /usr/libexec/ApplicationFirewall
for c in stat id date; do cp "$(command -v $c)" /usr/bin/$c.real; done
rm -f /usr/bin/sudo
for f in fdesetup csrutil sw_vers defaults plutil launchctl dscl stat id sudo date; do cp --remove-destination /opt/fake-macos/$f /usr/bin/$f; done
for f in spctl systemsetup sysadminctl; do cp /opt/fake-macos/$f /usr/sbin/$f; done
cp /opt/fake-macos/socketfilterfw /usr/libexec/ApplicationFirewall/; """
            docker("exec", name, "sh", "-c", install)
        # Wait for the manager to be up, then restart it so that the scan at start finds everything in place.
        for _ in range(60):
            if "wazuh-modulesd is running" in docker("exec", name, "/var/ossec/bin/wazuh-control", "status", check=False):
                break
            time.sleep(3)
        docker("exec", name, "sh", "-c", "rm -f /var/ossec/logs/ossec.log.old; : > /var/ossec/logs/ossec.log; /var/ossec/bin/wazuh-control restart")
        deadline, out = time.time() + 240, [{}, [], 0]
        while time.time() < deadline:
            time.sleep(5)
            got = docker("exec", name, "/var/ossec/framework/python/bin/python3", "-c", QUERY, check=False)
            log = docker("exec", name, "grep", "sca", "/var/ossec/logs/ossec.log", check=False)
            try:
                out = json.loads(got.strip().splitlines()[-1])
            except (ValueError, IndexError):
                continue
            if "Security Configuration Assessment scan finished" in log and (len(out[0]) >= 14 or mac is None):
                break
        return out[0], (out[1] or [None])[0], log
    finally:
        docker("rm", "-f", "-v", name, check=False)


def main():
    failures = 0
    ids = [str(i) for i in range(4001, 4015)]
    for image in sys.argv[1:] or ["wazuh/wazuh-manager:4.14.1"]:
        for label, mac, word, summary in (("compliant", fm.GOOD, "passed", [14, 0, 0, 100]), ("non-compliant", fm.BAD, "failed", [0, 14, 0, 0]),
                                          ("not a Mac", None, None, None)):
            results, totals, log = scan(image, mac)
            ok = results == ({i: word for i in ids} if word else {}) and totals == summary
            ok = ok and not any("WARNING" in line or "ERROR" in line for line in log.splitlines() if "macos" in line.lower() or "check" in line.lower())
            failures += not ok
            print(f"{'PASS' if ok else 'FAIL'}: {image} {label}: {len(results)} results, pass/fail/invalid/score {totals}")
            if not ok or os.environ.get("VERBOSE"):
                print(json.dumps(results, sort_keys=True), log, sep="\n")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
