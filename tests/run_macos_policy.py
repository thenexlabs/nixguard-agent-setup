"""Runs every check of sca/sca_soc2_macos.yml on this Mac and prints what each command answered.

The other tests use recorded output. This one shows what a real macOS says, so a change in a command's wording is seen.
A check may fail here (a CI Mac has no FileVault, for one), but it fails this script when the policy would skip a Mac, or a
command is missing or does not finish. Needs root, as the Wazuh agent runs, and PyYAML.

Run: sudo python3 tests/run_macos_policy.py
"""
import pathlib
import re
import shlex
import subprocess
import sys

import yaml

POLICY = pathlib.Path(__file__).resolve().parent.parent / "sca" / "sca_soc2_macos.yml"
TIMEOUT_S = 30  # the Wazuh agent's own limit for one command (sca.commands_timeout)


def run(rule):
    """(does the rule match, exit code, output) for one "c:<command> -> r:<pattern>" rule."""
    command, _, pattern = rule[2:].partition(" -> ")
    try:
        done = subprocess.run(shlex.split(command), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                              errors="replace", timeout=TIMEOUT_S, check=False)
    except FileNotFoundError:
        return None, "missing", command
    except subprocess.TimeoutExpired:
        return None, "timeout", command
    lines = done.stdout.splitlines()
    return any(re.search(pattern[2:], line) for line in lines), done.returncode, done.stdout.strip()


def main():
    policy = yaml.safe_load(POLICY.read_text(encoding="utf-8"))
    broken = []
    if not all(run(rule)[0] for rule in policy["requirements"]["rules"]):
        broken.append("the policy would skip this Mac")
    for check in policy["checks"]:
        results = [run(rule) for rule in check["rules"]]
        combine = any if check["condition"] == "any" else all
        if any(code == 127 for _, code, _ in results):
            state = "n/a "
        else:
            state = "pass" if combine(bool(matched) for matched, _, _ in results) else "fail"
        print(f"{state} {check['id']} {check['title']}")
        for matched, code, output in results:
            print(f"       matched={matched} exit={code} output={output[:300]!r}")
            if matched is None:
                broken.append(f"{check['id']}: command {code}: {output}")
    for line in broken:
        print("BROKEN:", line)
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
