"""Read SCA policies without running their rules.

Run python3 tests/check_policies.py for all of sca/, or give files or folders.
"""
import argparse
import os
from pathlib import Path
import re

import yaml


SCA = Path(os.path.relpath(Path(__file__).resolve().parents[1] / "sca"))
RULE = re.compile(r"^(?:not )?([fdprc]):")
SYSTEM = re.compile(r"\b(linux|macos|windows)\b", re.I)

# Look only at the target or command. Text matched in its output can name any OS.
WINDOWS = re.compile(
    r"\b[A-Z]:[\\/]|%(?:SystemRoot|SystemDrive|windir|ProgramFiles|ProgramData)%"
    r"|\b(?:HKEY_\w+|HKLM|HKCU|HKCR|HKU|HKCC):?[\\/]", re.I
)
# Only match at the root so C:/Users and /tmp/Users stay valid.
ROOT = r"(?<![\w./:])/"
MACOS = re.compile(ROOT + r"(?:System|Library|Applications|Users|Volumes)\b")
LINUX = re.compile(ROOT + r"(?:proc|sys|var/ossec|etc/(?:systemd|os-release|shadow|apt|yum|dnf))\b")
UNIX = re.compile(ROOT + r"(?:etc|var|usr|bin|sbin|opt|tmp|home|dev|root)\b")


def system_of(path, policy):
    for name in (path.stem, value(policy.get("file")), value(policy.get("id")), value(policy.get("name"))):
        match = SYSTEM.search(name.replace("_", " "))
        if match:
            return match.group().lower()


def wrong_path(system, kind, target):
    if system == "windows":
        return any(pattern.search(target) for pattern in (UNIX, LINUX, MACOS))
    if system in ("linux", "macos"):
        other = MACOS if system == "linux" else LINUX
        return kind == "r" or any(pattern.search(target) for pattern in (WINDOWS, other))
    return False


def rule_problems(rule, system):
    match = RULE.match(rule)
    if not match:
        yield "unknown rule kind"
        return
    target, _, patterns = rule[match.end():].partition(" -> ")
    if wrong_path(system, match[1], target):
        yield f"path for another system in the {system} rule"

    # A directory can have two arrows. Only split && after the command.
    for part in re.split(r" -> | && ", patterns):
        pattern = part.lstrip("!")
        if pattern.startswith(("r:", "n:")):
            expression = pattern[2:]
            if pattern.startswith("n:"):
                expression = expression.partition(" compare ")[0]
            try:
                re.compile(expression)
            except (re.error, OverflowError, RecursionError) as error:
                yield f"invalid regular expression ({error})"


# Keep the YAML nodes so even repeated text, quotes and comments get the right line.
def fields(node):
    if isinstance(node, yaml.MappingNode):
        return {key.value: item for key, item in node.value if isinstance(key, yaml.ScalarNode)}
    return {}


def value(node):
    if isinstance(node, yaml.ScalarNode) and node.tag != "tag:yaml.org,2002:null":
        return node.value
    return ""


def entries(node):
    return node.value if isinstance(node, yaml.SequenceNode) else [node]


def compliance_problems(node):
    for entry in entries(node) or [node]:
        mapping = fields(entry)
        if not mapping:
            yield entry, "compliance entry has no value"
        for name, codes in mapping.items():
            for code in entries(codes) or [codes]:
                if not value(code).strip():
                    yield code, f"compliance entry {name} has no value"


def inspect_section(section, system, requirements=False):
    data = fields(section)
    if not requirements:
        for name in ("title", "description", "rationale", "remediation"):
            # Wazuh runs a check without a rationale, and older checks here have none. An empty one is a mistake.
            if name == "rationale" and name not in data:
                continue
            if not value(data.get(name)).strip():
                yield data.get(name, section), f"missing {name}"
        if "compliance" in data:
            yield from compliance_problems(data["compliance"])

    if value(data.get("condition")) not in ("all", "any", "none"):
        yield data.get("condition", section), "condition must be all, any or none"
    rules = data.get("rules")
    if not isinstance(rules, yaml.SequenceNode) or not rules.value:
        yield rules or section, "no list of rules"
    else:
        for rule in rules.value:
            for problem in rule_problems(value(rule), system):
                yield rule, problem


def check_file(path, seen):
    try:
        doc = fields(yaml.compose(path.read_text(encoding="utf-8"), Loader=yaml.SafeLoader))
    except yaml.MarkedYAMLError as error:
        yield f"{path}:{error.problem_mark.line + 1}: invalid YAML ({error.problem})"
        return
    except (OSError, UnicodeError, yaml.YAMLError) as error:
        yield f"{path}:1: cannot read policy ({error})"
        return

    system = system_of(path, fields(doc.get("policy")))
    if "requirements" in doc:
        for node, problem in inspect_section(doc["requirements"], system, requirements=True):
            yield f"{path}:{node.start_mark.line + 1}: requirements: {problem}"

    checks = doc.get("checks")
    if not isinstance(checks, yaml.SequenceNode) or not checks.value:
        yield f"{path}:1: no list of checks"
        return
    for check in checks.value:
        identifier = fields(check).get("id")
        number = value(identifier).strip()
        if number:
            here = f"{path}:{identifier.start_mark.line + 1}"
            if number in seen:
                yield f"{here}: duplicate check id {number} (first used at {seen[number]})"
            else:
                seen[number] = here
        else:
            yield f"{path}:{(identifier or check).start_mark.line + 1}: check has no id"
        for node, problem in inspect_section(check, system):
            yield f"{path}:{node.start_mark.line + 1}: check {number}: {problem}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", type=Path, nargs="*", default=[SCA])
    files = set()
    for path in parser.parse_args().paths:
        if path.is_dir():
            files.update(p for p in path.rglob("*") if p.suffix in (".yml", ".yaml") and p.is_file())
        else:
            files.add(path)
    if not files:
        parser.error("no policies found")
    seen = {}
    count = 0
    for path in sorted(files):
        for finding in check_file(path, seen):
            print(finding)
            count += 1
    print(f"Files checked: {len(files)}. Problems found: {count}.")
    return int(count != 0)


if __name__ == "__main__":
    raise SystemExit(main())
