"""Static checks for windows/active-response/bitlocker_check.ps1 (no PowerShell needed). The manager rules 100104-100108
match the keys and values below, so the script must keep writing them; it must also keep the Windows Home fallback and
the once-a-day repeat that stops an alert every 5 minutes.
Run: python3 tests/bitlocker-check.test.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
with open(os.path.join(ROOT, "windows", "active-response", "bitlocker_check.ps1"), encoding="utf-8", newline="") as f:
    script = f.read()

required = {
    '"bitlocker_status"': "top-level key the gatekeeper rule 100104 reads",
    '"state"': "bitlocker_status.state (100104, 100108)",
    '"protection_status"': "rules 100105 and 100106",
    '"volume_status"': "rules 100105 and 100107",
    "'Off'": "the value rule 100106 matches",
    "'FullyDecrypted'": "the value rule 100107 matches",
    "-Compress": 'compact JSON, so the rules\' "key":"value" regexes match',
    "Win32_EncryptableVolume": "Windows Home (Device encryption) fallback",
    "New-TimeSpan -Hours 24": "an unchanged result repeats once a day, not every run",
    "-Append": "the agent reads appended lines",
}
failures = [f"missing {needle!r}: {why}" for needle, why in required.items() if needle not in script]
if "\r\n" not in script:
    failures.append("keep CRLF line endings (Windows PowerShell 5.1)")
for failure in failures:
    print("FAIL", failure)
print("ok" if not failures else f"{len(failures)} failure(s)")
sys.exit(1 if failures else 0)
