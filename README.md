# NixGuard Agent Setup — Wazuh agent installer for the NixGuard AI SOC

Wazuh agent installers for NixGuard, the AI-native SOC and continuous compliance platform. One script per OS (Linux, macOS, Windows) enrolls an endpoint.

## What is it

This repository holds the endpoint onboarding scripts for [NixGuard](https://nixguard.com), an AI-native active security operations center (SOC) and continuous compliance platform built on Wazuh open-source SIEM/XDR telemetry.

Each setup script installs the official [Wazuh](https://wazuh.com) agent, points it at your NixGuard manager, applies a tuned file integrity monitoring (FIM) profile, and deploys NixGuard active-response scripts used for threat remediation. Matching removal scripts uninstall the agent cleanly.

For the variant that enrolls agents into a group label on a shared manager, see [nixguard-free-agent-setup](https://github.com/thenexlabs/nixguard-free-agent-setup).

## Features

- **Cross-platform endpoint security agent**: Linux (Debian, Ubuntu, Kali, CentOS, RHEL, Fedora), macOS (Intel and Apple silicon) and Windows.
- **Clean reinstall**: any existing Wazuh agent is stopped and removed before the new one is installed, so the scripts can be re-run safely.
- **Tuned file integrity monitoring**: rate-limited, low-priority syscheck scans (12-hour baseline, no scan on start) with noisy paths such as `node_modules`, `.git` and container storage ignored to keep CPU and disk I/O low.
- **Compliance-driven encryption monitoring**: the NixGuard app adds `--requires-encryption` (Windows: `-requiresEncryption`) to the install command when your compliance standards include SOC 2, NIST SP 800-53, ISO 27001, GDPR, HIPAA, PCI DSS, PIPEDA or CIS Controls, and the script then installs a disk-encryption check (LUKS on Linux, FileVault on macOS, BitLocker on Windows) whose JSON output the agent forwards for compliance reporting. With `--soc2` (`-soc2`) it also installs the NixGuard SOC 2 SCA policy (`sca/`) locally on Linux and Windows.
- **Active response for threat detection and remediation**: installs `remove-threat` (quarantine or delete a flagged file) and `nixguard-remediate` (block an IP, restart a service, or upgrade a package) so NixGuard can act on alerts.
- **Linux audit support**: installs and enables `auditd`.

## Updating the Windows encryption check

An endpoint keeps the copy of `bitlocker_check.ps1` it downloaded at install. To update just that script, run in PowerShell as Administrator:

```powershell
Invoke-WebRequest -Uri https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/windows/active-response/bitlocker_check.ps1 -OutFile "C:\Program Files (x86)\ossec-agent\bitlocker_check.ps1" -UseBasicParsing
Start-ScheduledTask -TaskName "Wazuh-BitLocker-Check"
```

## Requirements

| Platform | Requirements |
| --- | --- |
| Linux | Debian, Ubuntu or Kali (apt/dpkg) or CentOS, RHEL or Fedora (yum/rpm); x86_64 or aarch64; systemd; root via `sudo` |
| macOS | Intel (x86_64) or Apple silicon (arm64); root via `sudo`; Homebrew recommended (used to install `jq`) |
| Windows | 64-bit Windows; PowerShell run as Administrator |

You also need:

- The **address of your NixGuard manager**, and an **agent name** for this machine. No API key is needed (older commands that pass one still work; it is ignored).
- Outbound network access from the endpoint (see [What the scripts change](#what-the-scripts-change)).

## Quick start / Installation

Download the script for your platform, review it, then run it with administrator rights. Replace the placeholders in angle brackets.

### Linux

```bash
curl -fsSLO https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/linux/agent-automatic-setup.sh
sudo bash agent-automatic-setup.sh <manager_address> <agent_name> [--requires-encryption] [--soc2]
```

### macOS

```bash
curl -fsSLO https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/mac/agent-automatic-setup.sh
sudo bash agent-automatic-setup.sh <manager_address> <agent_name> [--requires-encryption]
```

### Windows (PowerShell as Administrator)

```powershell
Invoke-WebRequest -Uri https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/windows/agent-automatic-setup.ps1 -OutFile agent-automatic-setup.ps1
powershell -ExecutionPolicy Bypass -File .\agent-automatic-setup.ps1 -agentName <agent_name> -ipAddress <manager_address> [-requiresEncryption] [-soc2]
```

Note the argument order differs on Windows: agent name comes first.

## Usage

### Uninstall the agent

Run from a clone of this repository (`git clone https://github.com/thenexlabs/nixguard-agent-setup.git`):

| Platform | Command |
| --- | --- |
| Linux | `sudo bash linux/agent-automatic-remove.sh` |
| macOS | `sudo bash mac/agent-automatic-remove.sh` |
| Windows | `.\windows\agent-automatic-remove.ps1` (PowerShell as Administrator) |

### Update the active-response scripts

The setup script downloads the active-response scripts once, at install time; nothing updates them afterwards, and
re-running setup reinstalls (and re-enrolls) the agent. To get new versions of `nixguard-remediate`,
`nixguard-unblock-ip`, (Linux) `nixguard-harden` and `nixguard-patch`, and (Windows) `nixguard-encryption` and `nixguard-protection` onto an endpoint that is already enrolled, run the update script for its platform (as root or
Administrator). It replaces only those scripts and applies the [endpoint telemetry](#endpoint-telemetry-credential-reads-and-persistence); the agent keeps its ID, and restarts only when the telemetry changed its config.

| Platform | Command |
| --- | --- |
| Linux | `curl -fsSLO https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/linux/update-active-response.sh && sudo bash update-active-response.sh` |
| macOS | `curl -fsSLO https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/mac/update-active-response.sh && sudo bash update-active-response.sh` |
| Windows | `Invoke-WebRequest -Uri https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/windows/update-active-response.ps1 -OutFile update-active-response.ps1; powershell -ExecutionPolicy Bypass -File .\update-active-response.ps1` |

### IP block results and unblock

`nixguard-remediate` blocks an IPv4 address in the host firewall (iptables or firewalld on Linux, pf on macOS, a
Windows Firewall rule named `NixGuard Block <ip>`), reads the rule back, and writes one result line to the agent's
`active-responses.log`, which every Wazuh agent forwards by default:

```text
2026/11/12 10:00:00 active-response/bin/nixguard-remediate: {"version":1,"command":"add","parameters":{"program":"nixguard-remediate"},"nixguard":{"action":"block-ip","target":"203.0.113.7","run":"ngr-...","result":"success","reason":"blocked"}}
```

Wazuh's built-in `ar_log_json` decoder and rule 657 turn that line into an alert, so NixGuard confirms the block from
the alerts index. Rule 657 is level 3, and a manager whose `log_alert_level` is 4 or more (NixGuard-provisioned
managers use 4) never stores it, so install `manager/nixguard_ar_rules.xml` on the manager: it raises the results to
level 5 (success) and 7 (failure). Install steps are in the file.

The same file carries NixGuard's ARTEX attack rules (100930-100937, group `artex`), on by default wherever the file is
installed. They are attack alerts, not results, so NixGuard plans a fix for them:

| Rule | Level | Fires on |
|---|---|---|
| 100930 | 12 | A web request with the ARTEX user agent `artex-enrich/*` or `norma/*` (Microsoft, 2026-11-25) |
| 100931 | 10 | A web request carrying a `webhook.site` callback (ARTEX's out-of-band exploit test) |
| 100932 | 14 | Microsoft Defender's `Behavior:Win64/ArtexAI` detection |
| 100933 / 100934 | 12 / 10 | A new / changed script (`.php`, `.jsp`, `.aspx` and similar) in a web root: a possible web shell |
| 100935 | 10 | A new or changed cron job, systemd unit, init script, `rc.local` or `profile.d` file |
| 100936 | 12 | A changed `authorized_keys` or `/etc/ld.so.preload` |
| 100937 | 10 | A program added to a Windows `Run` / `RunOnce` key |

The setup scripts watch the web roots in real time (`/var/www`, `/srv/www`, `/srv/http`, `/usr/share/nginx/html`,
`/var/spool/cron`; `C:\inetpub\wwwroot` when it exists). A web root created after the agent starts is picked up at the
next full scan (12 hours). The `cron-persist` attack drill now also raises 100935, which is the point of the drill.
Checked on a Wazuh 4.9.2 manager: 100930, 100931, 100933-100936 fired on real log lines and file changes;
100932 and 100937 pass the manager's configuration check but were not fired (no Windows host).

`nixguard-unblock-ip` removes only what `nixguard-remediate` added (iptables rules tagged `nixguard-block`, its exact
firewalld rich rule, its pf rule, the `NixGuard Block <ip>` Windows rule) and reports the same way. It is a separate
script, so an endpoint that does not have it does nothing when asked to unblock. Both accept only an IPv4 address.

Checks (no firewall is touched; fakes stand in for iptables, firewall-cmd, pfctl and netsh):
`bash tests/linux-active-response.test.sh`, `bash tests/mac-active-response.test.sh`,
`python3 -m unittest discover -s tests -p "test_*.py"`, `python3 tests/manager-rules.test.py` (manager rule levels).

### Endpoint hardening (Linux: Debian and Ubuntu)

`nixguard-harden` applies or undoes one named fix for CIS benchmark checks that Wazuh's Security Configuration
Assessment (SCA) reports as failed. The NixGuard app runs it as `!nixguard-harden.sh` with extra_args
`[apply|undo, <fix id>, <run id>]`. It knows only these fixes; any other id is refused:

| Fix id | What it changes | CIS checks (Ubuntu 24.04 ids) |
| --- | --- | --- |
| `net-redirects` | `/etc/sysctl.d/60-nixguard-network.conf`: no ICMP or packet redirects, no source routing, log martians. For hosts that are not routers | 35609, 35612, 35613, 35615, 35616 |
| `net-rp-filter` | `/etc/sysctl.d/60-nixguard-rp-filter.conf`: strict reverse path filtering. Not for multi-homed hosts with asymmetric routes | 35614 |
| `core-dumps` | `fs.suid_dumpable = 0` and `* hard core 0` in their own files | 35543 |
| `kernel-modules` | `/etc/modprobe.d/60-nixguard-net-modules.conf`: dccp, tipc, rds, sctp not loadable. Refused while one is loaded | 35604-35607 |
| `cron-permissions` | `/etc/crontab` 600, cron directories 700, owned by root | 35594-35599 |
| `sshd-config-permissions` | `/etc/ssh/sshd_config` 600, owned by root | 35640 |
| `sshd-limits` | `/etc/ssh/sshd_config.d/00-nixguard-hardening.conf`: MaxAuthTries 4, LoginGraceTime 60, MaxStartups 10:30:60, ClientAliveInterval 15, ClientAliveCountMax 3. Checked with `sshd -t` before reload. Never changes who may log in. A client that offers more than 4 keys needs `IdentitiesOnly` | 35646, 35652, 35655, 35657 |
| `login-banners` | `/etc/issue` and `/etc/issue.net` without OS details | 35547, 35548 |
| `apport-off` | Automatic error reporting off (`/etc/default/apport`, `apport.service`) | 35545 |
| `rsyslog-file-mode` | `/etc/rsyslog.d/60-nixguard.conf`: `$FileCreateMode 0640` | 35719 |
| `sudo-logfile` | Adds `Defaults logfile=/var/log/sudo.log` to `/etc/sudoers` (saved first; put back if `visudo -c` fails). Not in `/etc/sudoers.d`: the CIS policy's rule for that directory never matches (its file pattern lacks `r:`) | 35664 |
| `audit-rules` | `/etc/audit/rules.d/60-nixguard.rules`: audit rules for sudoers, the sudo log, time, network environment, identity files, mounts, sessions, logins, AppArmor, chcon/setfacl/chacl/usermod and kernel modules. Never `-e 2`. Not the noisy rules (every failed access or deletion) | 35731, 35733-35735, 35737, 35739-35741, 35743-35748 |

| `ssh-pq-kex` | `/etc/ssh/sshd_config.d/00-nixguard-pq-kex.conf`: hybrid post-quantum key exchange first (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`, whichever this OpenSSH has), then the server's other key exchanges in their old order, without SHA-1 ones. Checked with `sshd -t` before reload. Refused with `pq-unsupported` on OpenSSH older than 9.0 | PQC 7004, 7005 |
| `tls-pq-groups` | Only where `/etc/ssl/openssl.cnf` pins a `Groups`/`Curves` list without `X25519MLKEM768`: puts it first in that list (OpenSSL 3.5+ already prefers it by default). Read back with a real TLS 1.3 handshake on 127.0.0.1 offering only `X25519MLKEM768`; put back if it fails. TLS services use it after their next restart. Refused with `pq-unsupported` on OpenSSL older than 3.5 | PQC 7002 |

The two `pq` fixes only turn on hybrid key exchange (classical X25519 combined with ML-KEM, FIPS 203, or sntrup761) that
the OS's own OpenSSH and OpenSSL already ship. They never add cryptography of their own.

### Post-quantum readiness checks (Linux)

`sca/sca_pqc_linux.yml` (policy `nixguard_pqc_linux_v1`) is installed on every Linux endpoint by the setup script and
by `update-active-response.sh` (the agent loads it at its next restart). Its seven read-only checks are the crypto
inventory NixGuard's PQC readiness panel shows: OpenSSL with ML-KEM (7001), system TLS accepting `X25519MLKEM768`
(7002), OpenSSH with a post-quantum key exchange (7003) and preferring one (7004), no SHA-1 SSH key exchange (7005), no
TLS 1.0/1.1 in the system policy (7006), and RSA host keys of at least 3072 bits (7007). The NixGuard app keeps this
policy out of the security score. NIST IR 8547 deprecates RSA and elliptic-curve algorithms after 2030 and disallows
them after 2035.

Each fix saves what it changes the first time it runs (`/var/ossec/nixguard-harden/<fix id>/`), so undo puts back
exactly what was there. It reads its change back and writes one result line like the IP block does (action `harden` or
`unharden`, target the fix id), which manager rules 100914-100917 store. The SCA score changes at the agent's next SCA
scan; restarting the agent scans right away. On the lab endpoint (Ubuntu 24.04, 2026-11-13) these fixes cover 41 of its
134 failed checks.

Checks: `bash tests/linux-harden.test.sh` (a fake root and fake system commands; applying every fix and undoing every
fix must leave the fake root byte for byte as it was).

### Self-healing security patches (Linux: Debian and Ubuntu)

`nixguard-patch` upgrades one package to fix a vulnerability and reads the installed version back. The NixGuard app
runs it as `!nixguard-patch.sh` with extra_args `[patch|heal, <package>, <run id>, <fixed version or ->]`.

- `patch` tries once. If the upgrade fails it names the cause and reports it. Nothing else on the host changes.
- `heal` tries, and on a failure applies the one repair for that cause, then tries again. Each cause is repaired once
  (a held lock: up to 8 waits of 30 s), so a run always ends.

| Cause | What `heal` does |
| --- | --- |
| `lock-held` (another apt or dpkg run, often unattended-upgrades) | Waits and retries. Never kills the other run |
| `dpkg-interrupted` (an earlier install stopped half way) | `dpkg --configure -a` |
| `broken-deps` (unmet dependencies) | `apt-get -f install --no-remove` |
| `disk-full` (under 300 MB free for the download) | `apt-get clean`, which removes only downloaded package files |
| `index-corrupt` (hash or size mismatch) | Removes partial package lists, `apt-get update` |
| `repo-unreachable` (DNS, network, 404) | Waits once, `apt-get update` |
| `held`, `repo-untrusted`, `needs-removal`, `no-fix-available`, `not-installed`, `upgrade-failed` | Nothing: reported for a person. NixGuard never releases a hold, trusts a key, removes a package or installs new software |

Every upgrade uses `--only-upgrade --no-remove` and keeps local config files. The Wazuh agent is never upgraded this
way, and the host is never rebooted: a pending reboot is reported as `patched-reboot-required`. "success" means the
installed version read back is at or above the fixed version. The result line (action `patch`, target the package, plus
`installed`, `fixed`, `mode` and `healed`) is stored by manager rules 100918 (success) and 100919 (failure).

Checks: `bash tests/linux-patch.test.sh` (fake apt-get, dpkg and df; every cause, both modes, and refused input).

### Attack drills (Linux)

`linux/active-response/nixguard-drill.sh` runs one harmless attack drill so the NixGuard app can check whether the
activity was detected. NixGuard sends `!nixguard-drill.sh` with `[run, <drill>, <run id>]`. Each drill leaves the
marker `ngdrill-<8 hex of the run id>` in what the system logs, and the app looks for an alert carrying it.

| Drill | MITRE ATT&CK | What it does (all of it undone) |
|---|---|---|
| `ssh-bruteforce` | T1110.001 | 8 SSH sign-ins to 127.0.0.1 as an unknown user, no password sent. Needs a local sshd |
| `new-user` | T1136.001 | Creates a locked system account (no home, no shell), deletes it 5 s later |
| `cron-persist` | T1053.003 | Writes a comment-only file to `/etc/cron.d` (no job), removed after 15 minutes |
| `eicar` | T1105 | Writes the standard EICAR antivirus test file to `/tmp`, removed after 15 minutes |

Nothing is downloaded, no password is tried or set, and nothing leaves the host. Leftovers from an interrupted drill
are removed at the next run. The result line (action `drill`, target the drill, `marker`) is stored by manager rules
100920 (ran) and 100921 (could not run).

Checks: `bash tests/linux-drill.test.sh` (fake ssh, useradd and userdel; every drill, cleanup and refused input).

### System drive encryption (Windows)

`windows/active-response/nixguard-encryption.py` (built to `nixguard-encryption.exe`) checks BitLocker on the
endpoint's system drive, or turns its protection back on, for the NixGuard fix plan behind the alert "BitLocker
protection is OFF". NixGuard sends `!nixguard-encryption.exe` with `[<op>, <run id>]`, where op is `check` or `resume`.
It reads the state the way `bitlocker_check.ps1` does (the BitLocker PowerShell module, else the
`Win32_EncryptableVolume` WMI class that Windows Home's Device encryption has), and acts only on `%SystemDrive%`.

| Op | Result `success` | Result `failure` |
|---|---|---|
| `check` | `protected` (protection on, fully encrypted, a recovery password exists) | `no-recovery-key`, `protection-off`, `encrypting`, `not-encrypted`, `no-encryption-support`, `error` |
| `resume` | `already-on`, `resumed` (ran `manage-bde -protectors -enable <drive>` and read protection back as on) | `not-encrypted`, `no-recovery-key`, `not-in-effect`, `no-encryption-support`, `error` |

Any other op fails with `invalid-operation`. It never starts encrypting or decrypting a drive, never turns protection
off, and does not turn protection on for a drive with no recovery password protector, which could lock the owner out.
It never reads or logs a recovery key, only whether one exists. Besides `result` and `reason`, the result line
(action `encryption`, target the op) carries `protection` (`on`, `off`, `unknown`), `volume` (for example
`fully-encrypted`), `recovery_key` (`present`, `missing`, `unknown`) and `drive`; manager rules 100922 (success) and
100923 (failure) store it. An enrolled endpoint gets it by running `update-active-response.ps1` as Administrator.

Checks: `python3 -m unittest discover -s tests -p "test_*.py"` (fake PowerShell and manage-bde; every reason, the
exact manage-bde arguments, and refused input). Not yet run on a real Windows machine.

### Defender and firewall (Windows)

`windows/active-response/nixguard-protection.py` (built to `nixguard-protection.exe`) checks Microsoft Defender
real-time protection and Windows Firewall, or turns one of them back on, for the NixGuard fix plan behind the alerts
"Defender real-time protection was turned off" and "Windows Firewall was turned off". NixGuard sends
`!nixguard-protection.exe` with `[<op>, <run id>]`, where op is `check`, `defender-on` or `firewall-on`. It reads the
state with `Get-MpComputerStatus`, `Get-NetFirewallProfile -PolicyStore ActiveStore` (what Windows applies, group policy
included), the Defender and firewall policy keys, and Windows Security Center's list of antivirus and firewall products.

| Op | Result `success` | Result `failure` |
|---|---|---|
| `check` | `protected` (real-time protection on, all three firewall profiles on), `other-antivirus` (Defender passive because another antivirus is active; firewall on) | `defender-off`, `firewall-off`, `defender-and-firewall-off`, `defender-passive`, `defender-unavailable`, `firewall-unavailable`, `not-windows`, `error` |
| `defender-on` | `already-on`, `turned-on` (ran `Set-MpPreference -DisableRealtimeMonitoring $false` and read it back as on) | `defender-passive`, `defender-unavailable`, `managed-by-policy`, `tamper-protection`, `not-in-effect`, `not-windows`, `error` |
| `firewall-on` | `already-on`, `turned-on` (ran `Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True` and read all three back as on) | `firewall-unavailable`, `managed-by-policy`, `other-firewall`, `not-in-effect`, `not-windows`, `error` |

Any other op fails with `invalid-operation`. It never turns anything off, and changes nothing when the change would not
hold or could break what the owner chose: Defender in passive mode (another antivirus is the active one), tamper
protection on (the owner turns real-time protection on in Windows Security), a group policy or MDM policy that turns
it off (change the policy), or another firewall product registered with Security Center. Besides `result` and
`reason`, the result line (action `protection`, target the op) carries `defender` (`on`, `off`, `unknown`),
`defender_mode` (`active`, `passive`, `not-running`, `unknown`), `tamper_protection`, `defender_policy` (`yes`, `no`,
`unknown`), `other_antivirus`, `firewall` (`on`, `off`, `partial`, `unknown`), `firewall_off` (the profiles that are
off, for example `private,public`), `firewall_policy` and `other_firewall`; manager rules 100924 (success) and 100925
(failure) store it. An enrolled endpoint gets it by running `update-active-response.ps1` as Administrator.

Checks: `python3 -m unittest discover -s tests -p "test_*.py"` (fake PowerShell; every reason, the exact two change
commands, that the read script changes nothing, and refused input). Not yet run on a real Windows machine.

### Endpoint telemetry: credential reads and persistence

The setup and update scripts turn on the smallest set of events NixGuard's manager rules need to catch infostealers,
programs reading AI agent configs, and new persistence. Only paths, attributes and programs are collected, never what
a file holds.

| | Linux | Windows | macOS |
|---|---|---|---|
| Who read a browser's saved passwords, cookies or card data (Chrome, Chromium, Edge, Brave, Vivaldi `Login Data`, `Cookies`, `Web Data`; Firefox `logins.json`, `key4.db`, `cookies.sqlite`), an SSH private key (`~/.ssh/id_*`), or an AI agent's MCP config (Cursor, Windsurf, VS Code, Claude Desktop, Gemini CLI, Codex) | Linux audit watches (`-p r`) written by `nixguard-telemetry.sh` to `/etc/audit/rules.d/70-nixguard-telemetry.rules`, keys `nixguard_browser_creds`, `nixguard_ssh_keys`, `nixguard_ai_config`; the agent reads `/var/log/audit/audit.log` | A read audit entry (Everyone, ReadData, Success) on those files, set by `nixguard-telemetry.ps1`: event 4663 with the file and the program | Not possible without an Endpoint Security system extension |
| Which program ran `schtasks.exe`, and the task it created | | Process creation auditing, forwarded for `schtasks.exe` only (4688 with the parent program; command lines stay off), and 4698 (task created, with its command) | |
| New LaunchAgents and LaunchDaemons, changed MCP configs | | | `mac/config/fim.conf`: file integrity monitoring of `/Library/LaunchAgents`, `/Library/LaunchDaemons`, `/Users/*/Library/LaunchAgents` and the MCP configs, plus the list of plist names every 10 minutes |

- **Refresh:** a daily refresh (Linux `/etc/cron.d/nixguard-telemetry`; Windows scheduled task `NixGuard-Telemetry-Refresh`, also at startup and at every sign-in) watches browser profiles, keys and configs created since. The mac FIM paths use `/Users/*`, expanded at each scan.
- **Windows agent query:** the agent's Security channel query is changed only while it is Wazuh's stock one (or one this script wrote), and only after Windows accepts the new one. Process creation auditing is turned on only once the agent forwards `schtasks.exe` alone; if it was already on, nothing about it changes. The Security log grows to 192 MB (the CIS Level 1 size) if it is smaller.
- **Volume (estimated, per endpoint per day):** Linux and Windows workstations 20 to 250 events (mostly the browsers and `ssh` opening their own files, which the manager rules leave out); servers 0 to 20. macOS 144 small lists plus FIM changes.
- **Not covered:** a `.env` file can be anywhere and neither Linux audit nor Windows auditing takes wildcards; homes outside `/home` and `/root` on Linux; a browser that replaces a file (Firefox `logins.json`, Chrome `Local State`) loses the Windows audit entry until the next refresh (Linux watches follow the name); any file read on macOS.
- **Remove:** `agent-automatic-remove.sh` and `agent-automatic-remove.ps1` run `nixguard-telemetry … remove`, which takes away the watches, the audit entries, the audit policy it turned on and the refresh.

Checks: `bash tests/linux-telemetry.test.sh`, `bash tests/mac-telemetry.test.sh`,
`pwsh -NoProfile -File tests/windows-telemetry.test.ps1` (PowerShell 7 on any OS; the audit policy and audit entries
themselves need Windows and are not run).

### Verify the agent is running

- Linux: `systemctl status wazuh-agent` (logs: `journalctl -u wazuh-agent`)
- macOS: `sudo /Library/Ossec/bin/wazuh-control status`
- Windows: `Get-Service WazuhSvc`

### What the scripts change

| | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Wazuh agent | 4.9.1 (`.deb` / `.rpm`), service `wazuh-agent` | 4.7.4 (`.pkg`), installed under `/Library/Ossec` | 4.9.1 (`.msi`), service `WazuhSvc` |
| Extra packages | `curl`, `jq`, `wget`, `auditd` (`audit` on RHEL family) | `jq` via Homebrew if missing | Python 3.12.4 (all users) and PyInstaller, used to build the active-response `.exe` files |
| Encryption check (if your compliance standards require it) | `luks_check.sh` via root cron every 10 minutes | `filevault_check.sh` via LaunchDaemon `com.nixguard.filevaultcheck` every 5 minutes | `bitlocker_check.ps1` via scheduled task `Wazuh-BitLocker-Check` every 5 minutes, as SYSTEM; it reports a change at once and an unchanged result once a day, and reads Windows Home's Device encryption through WMI |
| SCA policies | `sca_pqc_linux.yml` (post-quantum readiness, always); `sca_soc2_linux.yml` with `--soc2` | none | `sca_soc2_windows.yml` with `-soc2` |
| Active response | `remove-threat.sh`, `nixguard-remediate.sh`, `nixguard-unblock-ip.sh`, `nixguard-harden.sh` | `remove-threat.sh`, `nixguard-remediate.sh`, `nixguard-unblock-ip.sh` | `remove-threat.exe`, `nixguard-remediate.exe`, `nixguard-unblock-ip.exe`, `nixguard-encryption.exe`, `nixguard-protection.exe` |
| Config | Rewrites the `<syscheck>` block in `ossec.conf` (backup saved alongside) | Appends FIM tuning to `ossec.conf` | Adds FIM directories and tuning to `ossec.conf` |
| Endpoint telemetry ([above](#endpoint-telemetry-credential-reads-and-persistence)) | Audit watches, `/var/ossec/bin/nixguard-telemetry.sh`, daily cron | `mac/config/fim.conf` appended to `ossec.conf` | Read audit entries, audit policy, Security channel query, scheduled task `NixGuard-Telemetry-Refresh` |

**Network:** the agent connects outbound to your NixGuard manager using the standard Wazuh agent ports (1514/TCP for events, 1515/TCP for enrollment; the scripts do not change them). During setup the scripts also make HTTPS requests to `packages.wazuh.com`, `raw.githubusercontent.com` (this repository) and on Windows `python.org` and PyPI. No inbound ports are opened.

**Warning:** setup removes any existing Wazuh agent on the machine first. On macOS the whole `/Library/Ossec` directory is deleted.

## Repository layout

```text
linux/    agent-automatic-setup.sh, agent-automatic-remove.sh, update-active-response.sh, active-response/
mac/      agent-automatic-setup.sh, agent-automatic-remove.sh, update-active-response.sh, active-response/
windows/  agent-automatic-setup.ps1, agent-automatic-remove.ps1, update-active-response.ps1, active-response/
manager/  nixguard_ar_rules.xml (Wazuh manager rules that store active-response results at level 5 and 7)
tests/    checks for the active-response scripts, the encryption checks and the manager rules
```

## Security

The setup scripts run with root or Administrator rights, so read them before running. To report a vulnerability, please use the security contact listed on [nixguard.com](https://nixguard.com) rather than opening a public issue.

## About NEX Level Labs

NixGuard is built by NEX Level Labs Inc., a deeptech cybersecurity company. Learn more about the [NixGuard AI SOC platform](https://nixguard.com) and [NEX Level Labs](https://thenex.world).
