#!/usr/bin/env python3
"""What the manager hears about files on THIS Mac: the changes in mac/config/fim.conf, and nothing about ordinary use.

Only for a throwaway Mac, set up with agent-automatic-setup.sh. .github/workflows/isolate-real-test.yml runs it on GitHub's
own Mac, before isolate_real.py, with the same manager in a VM.

    sudo python3 tests/real/mac_files_real.py before      before the setup: files that are there already
    sudo python3 tests/real/mac_files_real.py <agent name>

NIXGUARD_TEST_VM: see isolate_real.py. Not shown here: that macOS hides Downloads from the agent until a person allows it.
GitHub's Macs have that protection switched off.
"""
import json
import os
import subprocess
import sys
import time

HOME = "/Users/runner"
SUPPORT = HOME + "/Library/Application Support"
LOG = "/Library/Ossec/logs/ossec.log"
failures = 0


def check(name, ok, detail=""):
    global failures
    failures += not ok
    print(f"{time.strftime('%H:%M:%S')} {'PASS' if ok else 'FAIL'} {name}{f'  [{detail}]' if detail != '' else ''}", flush=True)
    return ok


def write(path, text="x\n"):
    """As the person who uses this Mac would, not as root."""
    subprocess.run(["sudo", "-u", "runner", "mkdir", "-p", os.path.dirname(path)], check=True)
    subprocess.run(["sudo", "-u", "runner", "tee", "-a", path], input=text.encode(), stdout=subprocess.DEVNULL, check=True)


def manager(*words):
    line = "bash /opt/nixguard-test/manager.sh " + " ".join("'" + w + "'" for w in words)
    done = subprocess.run(json.loads(os.environ["NIXGUARD_TEST_VM"]), input=line.encode() + b"\n", stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=120)
    return done.stdout.decode("utf-8", "replace").strip()


def wait(seconds, condition, every=5):
    end = time.time() + seconds
    while True:
        value = condition()
        if value or time.time() > end:
            return value
        time.sleep(every)


def scans():
    with open(LOG, encoding="utf-8", errors="replace") as f:
        return f.read().count("File integrity monitoring scan ended")


def alerts():
    lines = [line.split("\t") for line in manager("files").splitlines()]
    return {(line[1], line[2]) for line in lines if len(line) >= 3}


def look(agent):
    """The manager asks the agent to look at its files now; without that it looks every 12 hours."""
    before = scans()
    manager("scan", agent)
    return wait(600, lambda: scans() > before)


BEFORE = [f"{HOME}/.codex/config.toml", f"{HOME}/.claude/settings.json", f"{HOME}/Downloads/old-installer.pkg"]
if sys.argv[1] == "before":
    for path in BEFORE:
        write(path)
    sys.exit()

agent = wait(300, lambda: next((line.split()[0] for line in manager("agent", sys.argv[1]).splitlines()
                                if line.endswith(" active")), None))
if not check("the agent is connected", agent, agent):
    sys.exit(1)
if not check("the first look at the files has ended", wait(900, scans)):
    sys.exit(1)
with open(LOG, encoding="utf-8", errors="replace") as f:
    print("\n".join(line.strip()[:220] for line in f if "syscheckd" in line and ("/Users/" in line or "WARN" in line or "ERR" in line)))
time.sleep(20)
first = alerts()
check("setting this Mac up raises no alert about files", not first, sorted(first)[:10])

ORDINARY = [
    f"{HOME}/Documents/plan.docx", f"{HOME}/Desktop/notes.txt", f"{HOME}/Pictures/holiday.jpg",
    f"{HOME}/Downloads/invoice.pdf", f"{HOME}/Downloads/photo.png", f"{HOME}/Downloads/numbers.xlsx",
    f"{HOME}/Downloads/project/.git/objects/ab/cdef", f"{HOME}/Downloads/project/package.json",
    f"{HOME}/Downloads/project/node_modules/left-pad/index.js",
    f"{SUPPORT}/Code/User/settings.json", f"{SUPPORT}/Some App/cache.db", f"{HOME}/.zshrc", f"{HOME}/.claude/history.jsonl",
    f"{HOME}/Library/Preferences/com.example.some-app.plist",
]
NEW = [
    "/Library/LaunchDaemons/com.example.ci-daemon.plist", f"{HOME}/Library/LaunchAgents/com.example.ci-agent.plist",
    f"{HOME}/.cursor/mcp.json", f"{SUPPORT}/Claude/claude_desktop_config.json",
    f"{HOME}/Downloads/some-app.dmg", f"{HOME}/Downloads/Some App.app/Contents/MacOS/some-app",
]
for path in ORDINARY + NEW:
    if path.startswith(HOME):
        write(path)
    else:
        with open(path, "w", encoding="utf-8") as f:
            f.write("x\n")
write(BEFORE[0], "changed\n")
os.remove(BEFORE[2])
expected = {("added", path) for path in NEW} | {("modified", BEFORE[0]), ("deleted", BEFORE[2])}

check("the agent looks again when the manager asks", look(agent))
wait(120, lambda: expected <= alerts())
got = alerts()
for event, path in sorted(expected):
    check(f"{event}: {path}", (event, path) in got)
check("nothing else, after ordinary use", not got - expected, sorted(got - expected)[:20])

lines = manager("files").splitlines()
looked = look(agent)
time.sleep(20)
check("another look without a change raises nothing", looked and manager("files").splitlines() == lines, manager("files").splitlines()[len(lines):][:10])

# The list of start-up items is sent every 10 minutes.
check("a new start-up item is in the list the manager gets",
      wait(780, lambda: int(manager("seen", "nixguard-mac-persistence", "com.example.ci-agent.plist") or 0) > 0, every=20))
# When a check above fails: whether the agent said that it may have dropped events, and when.
with open(LOG, encoding="utf-8", errors="replace") as f:
    print("\n".join(line.strip()[:220] for line in f if "buffer" in line or "scan ended" in line or "scan started" in line or "rootcheck scan" in line))
print(f"\n{failures} failed" if failures else "\nall passed")
sys.exit(1 if failures else 0)
