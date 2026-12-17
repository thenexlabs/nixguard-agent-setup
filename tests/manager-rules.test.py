"""Checks for manager/nixguard_ar_rules.xml: every NixGuard result rule is a child of the stock rule 657 and is at
level 5 or more, so the manager stores it at Wazuh's default log_alert_level (3) and at the common hardened one (4,
which NixGuard-provisioned managers use). Failures stay above successes. The ARTEX attack rules (100930-100937) are
alerts NixGuard acts on, so they stay out of the active_response group, and are at level 10 or more.
Run: python3 tests/manager-rules.test.py
"""
import os
import sys
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# A Wazuh rules file has no single root element; wrap it to parse it.
with open(os.path.join(ROOT, "manager", "nixguard_ar_rules.xml"), encoding="utf-8") as f:
    tree = ET.fromstring("<root>" + f.read() + "</root>")

failures = []
groups = tree.findall("group")
results = [g for g in groups if "active_response" in g.get("name", "").split(",")]
attacks = [g for g in groups if "artex" in g.get("name", "").split(",")]
if len(groups) != 2 or len(results) != 1 or len(attacks) != 1:
    failures.append("expected one active_response group and one artex group")
    results, attacks = results[:1], attacks[:1]

rules = {r.get("id"): r for g in results for r in g.iter("rule")}
if sorted(rules) != [str(i) for i in range(100910, 100924)]:
    failures.append(f"unexpected result rule ids {sorted(rules)}")
for rule_id, rule in rules.items():
    level = int(rule.get("level"))
    if rule.findtext("if_sid") != "657":
        failures.append(f"{rule_id}: not a child of 657")
    if level < 5:
        failures.append(f"{rule_id}: level {level} is under 5: a manager with log_alert_level 4 drops it")
    fields = {f.get("name"): f.text for f in rule.findall("field")}
    if fields.get("nixguard.result") == "^failure$" and level < 7:
        failures.append(f"{rule_id}: a failure should be level 7 or more")

attack_rules = {r.get("id"): r for g in attacks for r in g.iter("rule")}
if sorted(attack_rules) != [str(i) for i in range(100930, 100938)]:
    failures.append(f"unexpected ARTEX rule ids {sorted(attack_rules)}")
for rule_id, rule in attack_rules.items():
    if int(rule.get("level")) < 10:
        failures.append(f"{rule_id}: an attack rule should be level 10 or more")
    if not (rule.findtext("if_sid") or rule.findtext("if_group")):
        failures.append(f"{rule_id}: a top-level rule would compete with the stock ruleset; give it a parent")
    if not rule.findall("mitre/id"):
        failures.append(f"{rule_id}: no MITRE ATT&CK id")
for g in attacks:
    if "active_response" in g.get("name", "").split(","):
        failures.append("the ARTEX rules must not be in active_response: NixGuard acts on them")

# The web-root and cron paths the rules watch are monitored by the Linux setup script.
with open(os.path.join(ROOT, "linux", "agent-automatic-setup.sh"), encoding="utf-8") as f:
    setup = f.read()
for path in ("/var/www", "/srv/www", "/usr/share/nginx/html", "/var/spool/cron"):
    if path not in setup:
        failures.append(f"linux setup does not monitor {path}")
rules.update(attack_rules)

for line in failures:
    print("FAIL:", line)
print(f"{len(rules)} rules checked, {len(failures)} failures")
sys.exit(1 if failures else 0)
