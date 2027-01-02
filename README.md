# NixGuard Agent Setup — Wazuh agent installer for the NixGuard AI SOC

Wazuh agent installers for NixGuard, the AI-native SOC and continuous compliance platform. One script per OS (Linux, macOS, Windows) enrolls an endpoint.

## What is it

This repository holds the endpoint onboarding scripts for [NixGuard](https://nixguard.com), an AI-native active security operations center (SOC) and continuous compliance platform built on Wazuh open-source SIEM/XDR telemetry.

Each setup script installs the official [Wazuh](https://wazuh.com) agent, points it at your NixGuard manager, applies a tuned file integrity monitoring (FIM) profile, and deploys NixGuard active-response scripts used for threat remediation. Matching removal scripts uninstall the agent cleanly.

For the variant that enrolls agents into a group label on a shared manager, see [nixguard-free-agent-setup](https://github.com/thenexlabs/nixguard-free-agent-setup).

## Features

- **Cross-platform endpoint security agent**: Linux (Debian, Ubuntu, Kali, CentOS, RHEL, Fedora, Amazon Linux 2 and 2023), macOS (Intel and Apple silicon) and Windows.
- **Clean reinstall**: any existing Wazuh agent is stopped and removed before the new one is installed, so the scripts can be re-run safely.
- **Tuned file integrity monitoring**: rate-limited, low-priority syscheck scans (12-hour baseline, no scan on start) with noisy paths such as `node_modules`, `.git` and container storage ignored to keep CPU and disk I/O low.
- **Compliance-driven encryption monitoring**: the NixGuard app adds `--requires-encryption` (Windows: `-requiresEncryption`) to the install command when your compliance standards include SOC 2, NIST SP 800-53, ISO 27001, GDPR, HIPAA, PCI DSS, PIPEDA or CIS Controls, and the script then installs a disk-encryption check (LUKS on Linux, FileVault on macOS, BitLocker on Windows) whose JSON output the agent forwards for compliance reporting. With `--soc2` (`-soc2`) it also installs the NixGuard SOC 2 SCA policy (`sca/`) locally on the endpoint (Linux, macOS and Windows).
- **Active response for threat detection and remediation**: installs `remove-threat` (quarantine or delete a flagged file) and `nixguard-remediate` (block an IP, restart a service, or upgrade a package) so NixGuard can act on alerts, and `nixguard-isolate-host` / `nixguard-release-host` to cut a hacked machine off the network and let it back on.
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
| Linux | Debian, Ubuntu or Kali (apt/dpkg) or CentOS, RHEL, Fedora or Amazon Linux 2 or 2023 (yum/rpm); x86_64 or aarch64; systemd; root via `sudo` |
| macOS | Intel (x86_64) or Apple silicon (arm64); root via `sudo` |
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
sudo bash agent-automatic-setup.sh <manager_address> <agent_name> [--requires-encryption] [--soc2]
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

On Windows it also deletes the `Wazuh-BitLocker-Check` scheduled task that setup adds for some compliance standards.
Python stays, because other programs may use it: uninstall it in Windows Settings if nothing else needs it. Check:
`pwsh -NoProfile -File tests/windows-remove.test.ps1`.
### Update the active-response scripts

The setup script downloads the active-response scripts once, at install time; nothing updates them afterwards, and
re-running setup reinstalls (and re-enrolls) the agent. To get new versions of `nixguard-remediate`,
`nixguard-unblock-ip`, `nixguard-harden` (Linux, macOS and Windows), (Linux) `nixguard-patch`, (Windows) `nixguard-encryption` and `nixguard-protection`, and `nixguard-isolate-host` and `nixguard-release-host` onto an endpoint that is already enrolled, run the update script for its platform (as root or
Administrator). It replaces only those scripts; the agent keeps its ID and needs no restart. It also refreshes the SOC 2
checks where setup installed them (`--soc2`, `-soc2` on Windows); the agent loads those at its next restart ("Re-scan now" in
NixGuard's Hardening tab restarts it).

| Platform | Command |
| --- | --- |
| Linux | `curl -fsSLO https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/linux/update-active-response.sh && sudo bash update-active-response.sh` |
| macOS | `curl -fsSLO https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/mac/update-active-response.sh && sudo bash update-active-response.sh` |
| Windows | `Invoke-WebRequest -Uri https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/windows/update-active-response.ps1 -OutFile update-active-response.ps1; powershell -ExecutionPolicy Bypass -File .\update-active-response.ps1` |

### SOC 2 checks on macOS

`sca/sca_soc2_macos.yml` (policy `nixguard_soc2_macos_v1`, checks 4001-4014) reads, and never changes: FileVault, the
firewall, Gatekeeper, System Integrity Protection, automatic updates and security responses, the screen lock, automatic
login, the guest account, Remote Login, Screen Sharing, Remote Apple Events, the clock, and whether this macOS still
gets security updates. Values set by a configuration profile (MDM) count, and a setting nobody touched counts as the
default macOS uses. A setting that cannot be read never passes. The screen lock belongs to the person signed in, so with
nobody signed in and no profile it is "not applicable". A Mac set up before 2026-12-21 has no SOC 2 checks: put the file
in `/Library/Ossec/ruleset/sca/` (owner `root:wazuh`, mode 640) and restart the agent. Tested with recorded macOS output in real Wazuh
4.7.5, 4.9.2 and 4.14.1 managers (`tests/sca-macos-engine.test.py`), not yet on a real Mac.

### IP block results and unblock

`nixguard-remediate` blocks an IPv4 address in the host firewall (iptables or firewalld on Linux, pf on macOS, a
Windows Firewall rule named `NixGuard Block <ip>`), reads the rule back, and writes one result line to the agent's
`active-responses.log`, which the agent forwards to the manager (on a Mac, because our setup script adds it: Wazuh's macOS installer leaves it out):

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
`python3 -m unittest discover -s tests -p "test_*.py"`, `python3 tests/check_policies.py` (reads every policy in `sca/` and names the line of a mistake; its tests: `python3 tests/check-policies.test.py`), `python3 tests/manager-rules.test.py` (manager rule levels),
`python3 tests/sca-macos-engine.test.py` (needs docker: the macOS SOC 2 policy in a real Wazuh manager, with fake macOS
commands).

### Isolate a host

`nixguard-isolate-host` cuts a hacked machine off the network but keeps it talking to its own Wazuh manager, so NixGuard
can still look at it and let it go. `nixguard-release-host` ends that. Both report one result line like the scripts
above, with action `isolate-host` or `release-host`; manager rules 100926 / 100927 (isolate, success / failure) and
100928 / 100929 (release) store it. The setup scripts install both; an enrolled endpoint gets them by running
`update-active-response`. No `<command>` block is needed on the manager.

| Command | Arguments |
|---|---|
| `!nixguard-isolate-host.sh` / `.exe` | `[allow, run, minutes]`: 1 to 8 manager IPv4 / IPv6 addresses joined by commas; `ngr-` and 20 hex; 60 to 10080 minutes (left out: 1440). Isolation always has an end |
| `!nixguard-release-host.sh` / `.exe` | `[run]` |

**What still works while isolated:** loopback, TCP to the manager's ports 1514 and 1515, DHCP renewal, IPv6 neighbour
discovery and "packet too big" errors. Nothing else, in or out; connections that were already open are cut too, and the
manager cannot open a new connection to the machine.

**Release a machine by hand**, as root or Administrator on the machine itself:

| OS | Command |
|---|---|
| Linux | `sudo bash /var/ossec/active-response/bin/nixguard-release-host.sh --local` (agent folder gone: `/var/lib/nixguard-isolate/nixguard-release-host.sh`) |
| macOS | `sudo bash /Library/Ossec/active-response/bin/nixguard-release-host.sh --local` (agent folder gone: `/var/db/nixguard-isolate/nixguard-release-host.sh`) |
| Windows | `& "C:\Program Files (x86)\ossec-agent\active-response\bin\nixguard-release-host.exe" --local` (agent folder gone: `C:\Program Files\NixGuard\isolate\nixguard-release-host.exe`) |

How it decides:

- **It refuses, with nothing changed,** when an argument is malformed, the agent is not connected to an address in
  `allow` on port 1514, the machine is itself a manager, or the firewall is not one it can use. After adding its rules it
  opens a new connection to the manager, and takes everything back at once if that fails.
- **DNS is blocked**, because it is an easy way to carry data out. If the agent is set up with a manager name, that name
  is pinned in the hosts file until release. The price: if the manager's address changes meanwhile, the machine is out of
  reach until its time is up.
- **It releases itself.** Before any rule goes in, a systemd timer (Linux, every minute), LaunchDaemon
  `com.nixguard.isolate` (macOS, every minute) or scheduled task `NixGuard Isolate` (Windows, every 5 minutes) starts
  running a copy of the release script kept outside the agent's folder. It releases when the time is up (by the clock or
  by time awake, whichever comes first), when isolating died half way, and when the saved state is damaged; it puts the
  rules back if something flushed them.
- **Isolation survives a reboot**, or an attacker could end it with one. macOS has a short gap at boot until the
  LaunchDaemon runs.
- **Isolating again** never shortens the time and keeps the first saved state. If it fails, the old isolation stays.
- **Setup and removal release first**, and stop if they cannot.

What it adds, all removed on release: Linux, nftables table `inet nixguard_isolate`, or without nftables the iptables
chains `NIXGUARD-ISOLATE`, `-OUT` and `-FWD` (systemd is required); macOS, pf anchor `nixguard/isolate` and the one line
that refers to it; Windows, block rules in the firewall group `NixGuard Isolate`. On Windows a block rule beats every
allow rule, group policy included, so no other rule or default is changed; a firewall profile that was off is on
meanwhile. It refuses there if a policy ignores local rules or another firewall product is in charge.

Limits: an attacker who is root or Administrator can undo it. Virtual machines bridged to the network, macvlan
containers, WSL2 and Hyper-V guests have their own way out. A machine that reaches its manager only through a VPN or a
proxy cannot be isolated (it rolls back). Where the iptables fallback is used with iptables-nft, empty built-in
chains (policy accept) that did not exist before can stay behind after a release; they do nothing. Windows allow rules set to "override block rules" (IPsec) still pass. On Linux,
isolating changes `/etc/systemd/system`, so rule 100935 may fire for NixGuard's own timer.

Checks: `bash tests/linux-isolate.test.sh`, `bash tests/mac-isolate.test.sh` (fakes; on a machine with bash 3.2 in front
of `PATH` it tests with the version macOS has) and `python3 -m unittest discover -s tests -p "test_*.py"` (fakes; with
`pwsh` on `PATH` it also runs the generated PowerShell against stub cmdlets). `sudo bash tests/linux-isolate-netns.test.sh`
isolates a real Linux network namespace with real nftables and iptables, and never touches the machine's own firewall;
it skips itself without root, `ip` and `nft`.

On real machines, each with a real Wazuh agent and a real manager that sends the commands through its API, as the app
does (`.github/workflows/isolate-real-test.yml`, on GitHub's own machines, free for this public repository):

- `tests/real/isolate_real.py` isolates and releases the Mac or Windows machine it runs on: what passes and what does
  not, both ways; an old connection is cut; a restarted agent finds its manager; isolating again; the timer puts removed
  rules back and ends the isolation; hosts file, firewall and timer are as before afterwards. Only for a throwaway machine.
- `bash tests/real/linux-restart.sh` (Docker) restarts a Linux machine while isolated, takes its manager away and deletes
  its agent: it stays isolated, and still releases itself at the end.

**Not tried:** a restart of a real Mac or Windows machine while isolated, Windows 10 and 11 (the test runs Windows Server
2025), a Mac with Apple silicon, Wi-Fi and VPNs, and machines managed by a company profile or group policy.

### Endpoint hardening (Linux)

`nixguard-harden` applies or undoes one named fix for CIS benchmark checks that Wazuh's Security Configuration
Assessment (SCA) reports as failed. The NixGuard app runs it as `!nixguard-harden.sh` with extra_args
`[apply|undo, <fix id>, <run id>]`. It knows only these fixes; any other id is refused. CIS ids in the table are the
Ubuntu 24.04 policy's; the other distributions' ids are in the script, next to each fix:

| Fix id | What it changes | CIS checks (Ubuntu 24.04 ids) |
| --- | --- | --- |
| `net-redirects` | `/etc/sysctl.d/60-nixguard-network.conf`: no ICMP or packet redirects, no source routing, log martians. For hosts that are not routers | 35609, 35612, 35613, 35615, 35616 |
| `net-rp-filter` | `/etc/sysctl.d/60-nixguard-rp-filter.conf`: strict reverse path filtering. Not for multi-homed hosts with asymmetric routes | 35614 |
| `core-dumps` | `fs.suid_dumpable = 0` and `* hard core 0` in their own files. Where systemd-coredump is installed, also `Storage=none` and `ProcessSizeMax=0` in `/etc/systemd/coredump.conf` (saved first), which the RHEL-family checks read | 35543; RHEL 9 28031, 28032 |
| `kernel-modules` | `/etc/modprobe.d/60-nixguard-net-modules.conf`: dccp, tipc, rds, sctp not loadable. Refused while one is loaded | 35604-35607 |
| `cron-permissions` | `/etc/crontab` 600, cron directories 700, owned by root | 35594-35599 |
| `sshd-config-permissions` | `/etc/ssh/sshd_config` 600, owned by root | 35640 |
| `sshd-limits` | `/etc/ssh/sshd_config.d/00-nixguard-hardening.conf`: MaxAuthTries 4, LoginGraceTime 60, MaxStartups 10:30:60, ClientAliveInterval 15, ClientAliveCountMax 3. Checked with `sshd -t` before reload. Never changes who may log in. A client that offers more than 4 keys needs `IdentitiesOnly` | 35646, 35652, 35655, 35657 |
| `login-banners` | `/etc/issue` and `/etc/issue.net` without OS details. A symlink (SUSE's `/etc/issue` points into `/run`) is replaced by a file and put back on undo | 35547, 35548 |
| `apport-off` | Automatic error reporting off (`/etc/default/apport`, `apport.service`) | 35545 |
| `rsyslog-file-mode` | `/etc/rsyslog.d/60-nixguard.conf`: `$FileCreateMode 0640`. `not-installed` without `/etc/rsyslog.conf` | 35719 |
| `sudo-logfile` | Adds `Defaults logfile=/var/log/sudo.log` to `/etc/sudoers` (saved first; put back if `visudo -c` fails). Not in `/etc/sudoers.d`: the CIS policy's rule for that directory never matches (its file pattern lacks `r:`) | 35664 |
| `audit-rules` | `/etc/audit/rules.d/60-nixguard.rules`: audit rules for sudoers, the sudo log, time, network environment, identity files, mounts, sessions, logins, AppArmor or SELinux, chcon/setfacl/chacl/usermod and kernel modules. Never `-e 2`. Not the noisy rules (every failed access or deletion) | 35731, 35733-35735, 35737, 35739-35741, 35743-35748 |

| `ssh-pq-kex` | `/etc/ssh/sshd_config.d/00-nixguard-pq-kex.conf`: hybrid post-quantum key exchange first (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`, whichever this OpenSSH has), then the server's other key exchanges in their old order, without SHA-1 ones. Checked with `sshd -t` before reload. Refused with `pq-unsupported` on OpenSSH older than 9.0, and with `crypto-policies` where the OS's system-wide crypto policy sets SSH algorithms (`/etc/crypto-policies/config`: RHEL 8+, Fedora, Amazon Linux 2023, newer SUSE) | PQC 7004, 7005 |
| `tls-pq-groups` | Only where `/etc/ssl/openssl.cnf` pins a `Groups`/`Curves` list without `X25519MLKEM768`: puts it first in that list (OpenSSL 3.5+ already prefers it by default). Read back with a real TLS 1.3 handshake on 127.0.0.1 offering only `X25519MLKEM768`; put back if it fails. TLS services use it after their next restart. Refused with `pq-unsupported` on OpenSSL older than 3.5, and with `crypto-policies` as above | PQC 7002 |
| `host-firewall` | Turns ufw on without cutting anything off: every port listening on a non-loopback address at that moment (`ss -lntu`) gets an allow rule first (comment `nixguard`), plus CIS's loopback rules (allow in and out on `lo`, deny `127.0.0.0/8` and `::1` from elsewhere). When ufw is already on, its rules are the owner's: only the loopback rules are added and no port is opened. Default policies in `/etc/default/ufw` are not changed. Refused with `other-firewall` while firewalld, nftables or netfilter-persistent is active, with `ports-unknown` if the listening ports cannot be read, and with `not-installed` without ufw. If ufw refuses any step, everything is put back. A service started later needs its own allow rule. **RHEL family, Amazon Linux and SUSE: firewalld**, same rule: when it is off, every listening port goes into the default zone (`firewall-offline-cmd`) before it starts, and into every other active zone once it runs; each is read back in every active zone, and if any is missing firewalld is stopped and `/etc/firewalld` put back. When it already runs, nothing is opened; only its start at boot is turned on. Refused with `other-firewall` while ufw, nftables, iptables or SuSEfirewall2 is active or Docker runs, and with `not-installed` without firewalld (Amazon Linux 2 ships none) | 35622, 35623; RHEL 8 5097, SLES 15 21077, Amazon Linux 2 20580; SOC 2 2003 |
| `auto-updates` | `/etc/apt/apt.conf.d/60-nixguard-auto-upgrades`: `APT::Periodic::Update-Package-Lists` and `Unattended-Upgrade` "1"; enables `apt-daily.timer` and `apt-daily-upgrade.timer` if they are disabled. What gets installed stays the OS's choice (`50unattended-upgrades`: security updates by default) and it never reboots unless that file already says so. Never installs a package (`not-installed` without unattended-upgrades). Refused with `set-elsewhere` when a masked apt timer, `APT::Periodic::Enable "0"` or a later apt.conf.d file keeps it off. Other OS families: see [Automatic updates by OS](#automatic-updates-by-os) | SOC 2 2008 |
| `shell-timeout` | `/etc/profile.d/60-nixguard-tmout.sh`: `TMOUT=900`, read-only, exported. Interactive shells idle at the prompt for 15 minutes close; running programs are not affected. Refused with `set-elsewhere` when another file already makes `TMOUT` read-only | 35705 |
| `sshd-banner` | `/etc/ssh/sshd_config.d/00-nixguard-banner.conf`: `Banner /etc/issue.net`. Checked with `sshd -t` before reload. Refused with `needs-login-banners` until `/etc/issue.net` holds no OS details (the `login-banners` fix), so SSH never shows the OS version before login | 35644 |
| `ssh-root-login` | `PermitRootLogin no` as the first line of `/etc/ssh/sshd_config` (sshd uses the first value; the CIS and SOC 2 checks read that file), with a comment line; undo takes exactly those two lines out. Refused with `no-other-admin` unless this host's own files show another way to run commands as root over SSH: a user with a login shell whom sudoers lets run any command (directly or through a group such as `sudo` or `wheel`), who can log in over SSH (a key in `~/.ssh/authorized_keys`, or a password while sshd takes passwords) and can then use sudo (`NOPASSWD`, or a password of their own). Also refused while sshd has `AllowUsers`, `AllowGroups`, `DenyUsers` or `DenyGroups`. Checked with `sshd -t` before reload; open sessions stay | 35659; SOC 2 2002 |
| `account-file-permissions` | Only takes permissions away: `/etc/passwd`, `/etc/group` and their `-` backups at most 644, root:root; the shadow files at most 640 with group root or shadow (Debian, Ubuntu, SUSE, Alpine) or 000 root:root (RHEL family, as it ships). Modes and owners saved first | 35761-35768 |

#### Which OS gets which fix

The OS family comes from `/etc/os-release` (read, never run). A fix that does not fit the host is refused with
`unsupported-os` (apply only; undo always works from what was saved), and so is any OS not listed here.

| Family | `ID` / `ID_LIKE` | Differences |
| --- | --- | --- |
| Debian, Ubuntu | `debian`, `ubuntu` | All fixes, as above |
| RHEL, Rocky, Alma, CentOS Stream, Fedora, Amazon Linux 2 and 2023 | `rhel`, `centos`, `fedora`, `amzn` | No `apport-off`. firewalld, dnf-automatic or yum-cron. Shadow files 000. `ssh-pq-kex` and `tls-pq-groups` refused with `crypto-policies` (not on Amazon Linux 2) |
| SLES, openSUSE Leap and Tumbleweed, SLE Micro | `suse`, `opensuse` | No `apport-off`. firewalld, a zypper patch timer or transactional-update. `crypto-policies` as above where the host has them |
| Alpine | `alpine` | Only the fixes whose files Alpine reads the same way. Refused there: `core-dumps` (no PAM limits), `audit-rules`, `host-firewall`, `auto-updates` (no standard updater), `shell-timeout` (ash has no `TMOUT`), `apport-off`. The script needs `bash` and `jq`, which Alpine does not have by default, and the setup script does not install Alpine agents |

Every fix needs `awk`, `sed`, `grep` and `stat`; without one (openSUSE Tumbleweed's container image has no `awk`) every
fix is refused with `not-installed` before anything is read.

The sshd fixes (`sshd-limits`, `sshd-banner`, `ssh-pq-kex`) write drop-ins in `/etc/ssh/sshd_config.d`. Where
`sshd_config` reads no drop-ins (RHEL 8, Amazon Linux 2), one line,
`Include /etc/ssh/sshd_config.d/00-nixguard-*.conf`, goes at its top with a comment line, and leaves again with the last
NixGuard drop-in. Where only the OS's own copy in `/usr/etc/ssh` exists and it reads no drop-ins, they are refused with
`sshd-config-layout`: writing `/etc/ssh/sshd_config` would replace the OS's whole configuration.

#### Automatic updates by OS

| OS | What `auto-updates` turns on | Refused |
| --- | --- | --- |
| Debian, Ubuntu | unattended-upgrades, as above | `not-installed`, `set-elsewhere` |
| RHEL, Rocky, Alma, Fedora | dnf-automatic: `/etc/dnf/automatic.conf` saved, `apply_updates = yes` and, unless it already installed updates, `upgrade_type = security`; `dnf-automatic.timer` on. Reboots stay as that file says (`never` by default). Fedora 41+ (dnf5) has no file in `/etc`: one of NixGuard's own overrides the defaults in `/usr/share/dnf5` | `not-installed` without dnf-automatic; `set-elsewhere` while the timer is masked |
| CentOS Stream | Nothing | `no-security-errata`: its repositories publish no security advisories, so security-only updates would install nothing |
| Amazon Linux 2023 | dnf-automatic, as for RHEL | `release-locked` while the repository is locked to one release (the default: fixes come in new releases, so nothing would be installed); set `releasever=latest` first |
| Amazon Linux 2 | yum-cron: `/etc/yum/yum-cron.conf` saved, `apply_updates = yes` and, unless it already installed updates, `update_cmd = security`; `yum-cron.service` on | `not-installed` without yum-cron |
| SLES, openSUSE Leap and Tumbleweed | A timer of NixGuard's own, `nixguard-security-patch.timer`, runs `zypper --non-interactive patch --category security` daily (zypper skips any patch that needs a person, and never reboots). Already in place when `os-update.timer`, `transactional-update.timer` or a YaST online-update cron job is on | `not-installed` without zypper or systemd |
| SLE Micro, openSUSE MicroOS | `transactional-update.timer` on; updates take effect at the next reboot, which stays the OS's choice | `set-elsewhere` while it is masked |

SOC 2 check 2008 reads each of these back (one rule per package manager, condition `any`). Wazuh runs an SCA command
without a shell, so each rule runs its test in `sh -c`; checked on a Wazuh 4.14.1 SCA scan (2026-12-19) for apt, dnf,
yum-cron and the SUSE timers, on and off.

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

Before it changes anything, `apply` checks whether the setting is already in place. If it is (and NixGuard did not put it
there), the result is `success` with reason `already-compliant`, nothing is changed, and undo has nothing to do
(`not-applied`).

Each fix saves what it changes the first time it runs (`/var/ossec/nixguard-harden/<fix id>/`), so undo puts back
exactly what was there. It reads its change back and writes one result line like the IP block does (action `harden` or
`unharden`, target the fix id), which manager rules 100914-100917 store. The SCA score changes at the agent's next SCA
scan; restarting the agent scans right away. On the lab endpoint (Ubuntu 24.04, 2026-11-13) the first twelve fixes cover
41 of its 134 failed checks; `host-firewall`, `shell-timeout` and `sshd-banner` match 4 more of them by title (not yet
run on the lab endpoint).

Checks: `bash tests/linux-harden.test.sh` runs every fix for every OS family above (a fake root with each family's own
files: apply, already in place, undo, refusals; the fakes are listed at the top of the file). Real systems, 2026-12-19:
in Debian 12, Ubuntu 24.04, Rocky 9, Alma 9, Fedora 41, Amazon Linux 2 and 2023 and openSUSE Leap 15.6 containers, the
fixes those images can take (banners, shell timeout, account files, cron, kernel modules, and the refusals of the rest)
applied with the OS's own tools and undo left `/etc` byte for byte as before; Tumbleweed's image refused everything (no
`awk`). With a real OpenSSH 9.6 server (Ubuntu 24.04 container), `ssh-root-login` refused with no other admin, then
blocked root's key login while the sudo user still logged in and ran `sudo -n`, and undo let root in again; with the
`Include` line removed, `sshd-limits`, `sshd-banner` and their undo left `sshd_config` byte for byte as before.
firewalld, dnf-automatic, yum-cron, zypper and Alpine were not run for real (no packages in the images): faked only.
On Ubuntu, `host-firewall`, `auto-updates`, `shell-timeout` and `sshd-banner` were also run against the real ufw, iptables, ss, apt-config and sshd in an Ubuntu 24.04 container (2026-12-19; only
systemctl was a stub, as the container has no systemd): with the firewall on, the SSH server and a web app that were
listening still answered and a server started afterwards was blocked; undo left `/etc/ufw` byte for byte as before and
ufw off.

### Endpoint hardening (Windows and macOS)

The same contract as on Linux, for the laptops most small companies run: `windows/active-response/nixguard-harden.ps1`
(started by `nixguard-harden.exe`, which the setup and update scripts build from `nixguard-harden.py`; the app runs
`!nixguard-harden.exe`) and `mac/active-response/nixguard-harden.sh` (the app runs `!nixguard-harden.sh`), with
extra_args `[apply|undo, <fix id>, <run id>]` and the same result line (action `harden` or `unharden`), so manager
rules 100914-100917 store it unchanged. Every fix checks first and reports `already-compliant` without changing
anything when the setting is already in place; changes only the values that fail (a stricter value stays); saves what
it changes the first time (`C:\Program Files (x86)\ossec-agent\nixguard-harden\<fix id>\saved.json`,
`/Library/Ossec/nixguard-harden/<fix id>/`), so undo puts back exactly what was there; reads its change back; never
turns a security feature off and never touches user files.

| Fix id | What it changes | CIS checks (Windows 11 Enterprise / macOS 14 ids) |
| --- | --- | --- |
| `win-screen-lock` | `InactivityTimeoutSecs` 900: the computer locks after 15 idle minutes | 26025 |
| `win-account-lockout` | `net accounts`: a local account locks for 15 minutes after 5 wrong passwords in 15 minutes. Refused on a domain controller (it would change the domain's policy) | 26005-26007, SOC 2 3004 |
| `win-audit-policy` | `auditpol` by subcategory GUID: sign-ins, account and group changes, policy changes, system integrity; and `SCENoApplyLegacyAuditPolicy` 1. Only adds success or failure auditing; never removes any. Not process creation, file shares or object access | 26139, 26141, 26142, 26145-26150, 26155-26157, 26163-26165, 26013, SOC 2 3005 |
| `win-defender-scanning` | Defender policy: block potentially unwanted apps, scan removable drives and e-mail, compute file hashes. Refused with `other-antivirus` when Defender is passive, `defender-unavailable` when it is not running | 26393, 26400-26402 |
| `win-autoplay-off` | No AutoPlay and no AutoRun on any drive | 26301-26303 |
| `win-smb-legacy-off` | SMB1 server off; SMB1 client driver off the way Microsoft documents it (the Workstation service stops depending on `MRxSmb10` first; takes effect at restart); no insecure guest logons. Refused with `legacy-smb-in-use` while an SMB1 connection is open | 26172, 26173, 26195 |
| `win-attack-rules` | Defender's attack surface reduction rules: blocks programs that read the Windows sign-in process (LSASS); only watches hidden scripts, script files that start downloads, copied Windows tools and ransomware-like programs. A stricter rule stays, rules NixGuard does not know are left alone, and Undo leaves a rule someone changed later. Refused with `other-antivirus`, `defender-unavailable`, `real-time-off`, `cloud-protection-off` (two of the rules need it) or `managed-by-policy` | none |
| `mac-firewall` | Application firewall on, stealth mode on (`socketfilterfw`). Signed apps keep receiving connections; never "block all" | 34007, 34008 |
| `mac-gatekeeper` | `spctl --master-enable`. Undo on macOS 15 needs a person to confirm in System Settings: it reports `needs-person` and keeps its saved state | 34024 |
| `mac-auto-updates` | `/Library/Preferences`: check, download and install updates, security responses, App Store app updates. Only keys that fail | 34001-34005 |
| `mac-guest-off` | `sysadminctl -guestAccount off`, `-smbGuestAccess off`. The Guest home folder is left alone | 34035, 34036 |
| `mac-login-message` | `LoginwindowText`: "Authorized users only. All activity may be monitored and reported." | 34031 |
| `mac-filevault` | Report only: `already-compliant` when FileVault is on, otherwise `needs-person` (or `encrypting`). Turning it on asks for a user's password and shows the recovery key, so a person does it | 34025 |

Refusal reasons, all leaving the endpoint unchanged: `managed-by-policy` (Windows: on a domain member, a group policy
value is already set to something else, so a local change would not last), `managed-by-profile` (macOS: a
configuration profile owns the setting), `domain-controller`, `other-antivirus`, `defender-unavailable`,
`real-time-off`, `cloud-protection-off`, `legacy-smb-in-use`, `state-unknown` (the current setting could not be read, or could not be put back exactly),
`needs-person`, `encrypting`, `not-installed`, `unsupported-os`. `change-failed`: Windows or macOS refused a
write half way, and what that run changed was put back. `timed-out`: the Windows script did not finish in 150 s.

Left out on purpose: macOS screen lock (since macOS 10.13 only the user or a configuration profile can set "require
password after sleep"); LSASS protection (CIS asks for the UEFI lock, which a script cannot undo); macOS account
lockout (`pwpolicy` cannot put back a partial policy exactly); Windows minimum password length (it changes what every
local user may choose next).

Checks: `pwsh -NoProfile -File tests/windows-harden.test.ps1` (PowerShell 7 on any OS; fakes replace every function
that reads or changes Windows), `python3 -m unittest tests.test_windows_harden_launcher`, `bash
tests/mac-harden.test.sh` (fake `defaults`, `socketfilterfw`, `spctl`, `sysadminctl`, `fdesetup`). Applying every fix
and undoing it must leave the fake system exactly as it was. On a real Windows Server 2022 and 2025
(`.github/workflows/windows-policy-test.yml`, `tests/real/windows-policy.ps1`): the account lockout fix and its undo, and
the SOC 2 checks 3003 to 3005 with each setting on both sides of its limit. The Defender attack rules and their undo run
there too (`tests/real/windows-attack-rules.ps1`). The other fixes have not run on a real Windows
or Mac endpoint in a test.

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

### Verify the agent is running

- Linux: `systemctl status wazuh-agent` (logs: `journalctl -u wazuh-agent`)
- macOS: `sudo /Library/Ossec/bin/wazuh-control status`
- Windows: `Get-Service WazuhSvc`

### What the scripts change

| | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Wazuh agent | 4.9.1 (`.deb` / `.rpm`), service `wazuh-agent` | 4.7.4 (`.pkg`), installed under `/Library/Ossec` | 4.9.1 (`.msi`), service `WazuhSvc` |
| Extra packages | `curl`, `jq`, `wget`, `auditd` (`audit` on RHEL family) | None. Removing malware and blocking an address need `jq` (macOS 15 and later have it); the setup says so if it is missing | Python 3.12.4 (all users) and PyInstaller, used to build the active-response `.exe` files |
| Encryption check (if your compliance standards require it) | `luks_check.sh` via root cron every 10 minutes | `filevault_check.sh` via LaunchDaemon `com.nixguard.filevaultcheck` every 5 minutes | `bitlocker_check.ps1` via scheduled task `Wazuh-BitLocker-Check` every 5 minutes, as SYSTEM; it reports a change at once and an unchanged result once a day, and reads Windows Home's Device encryption through WMI |
| SCA policies | `sca_pqc_linux.yml` (post-quantum readiness, always); `sca_soc2_linux.yml` with `--soc2` | `sca_soc2_macos.yml` with `--soc2` | `sca_soc2_windows.yml` with `-soc2` |
| Active response | `remove-threat.sh`, `nixguard-remediate.sh`, `nixguard-unblock-ip.sh`, `nixguard-harden.sh`, `nixguard-isolate-host.sh`, `nixguard-release-host.sh` | `remove-threat.sh`, `nixguard-remediate.sh`, `nixguard-unblock-ip.sh`, `nixguard-isolate-host.sh`, `nixguard-release-host.sh` | `remove-threat.exe`, `nixguard-remediate.exe`, `nixguard-unblock-ip.exe`, `nixguard-encryption.exe`, `nixguard-protection.exe`, `nixguard-isolate-host.exe`, `nixguard-release-host.exe` |
| Config | Rewrites the `<syscheck>` block in `ossec.conf` (backup saved alongside) | Appends [`mac/config/fim.conf`](mac/config/fim.conf) to `ossec.conf` (see [What NixGuard watches on a Mac](#what-nixguard-watches-on-a-mac)) | Adds FIM directories and tuning to `ossec.conf` |

If a download fails, the setup tries again, finishes what it can, and ends with a list of what is missing instead of
saying that it worked. If the agent's own installer can't be downloaded, it stops with exit code 1 before it touches the
agent that is there.

### Amazon Linux

Amazon Linux 2 and 2023. Older versions are refused before anything changes. Setup installs only what the machine lacks: `curl`, `wget`, `jq`, `audit`,
`iptables` (it adds no rules) and, for the disk encryption check, `cronie`, with cron switched on.
Amazon Linux 2023 ships the audit rule `-a task,never`, which stops the kernel from auditing any program. Setup
comments it out in `/etc/audit/rules.d/audit.rules` and loads the rules again; uninstalling does not put it back.

`bash tests/real/amazon-linux.sh` (Docker, about 3 minutes) runs the setup, a failed setup, a second setup and the uninstall on both versions
against a real Wazuh manager, and checks the scans, an SSH alert and an IP block. It uses Amazon's container images on x86_64.
**Not tried yet:** a real EC2 machine, ARM64 (Graviton), SELinux, and `auditd` running with the audit rules loaded in Amazon's own kernel.

### What NixGuard watches on a Mac

Besides Wazuh's own list (`/etc` and the system's programs), the setup adds:

| What | Where | When |
|---|---|---|
| Start-up items: new, changed, deleted | `/Library/LaunchAgents`, `/Library/LaunchDaemons`, every person's `~/Library/LaunchAgents` | When the agent starts and every 12 hours |
| The names of all start-up items | The same folders | Every 10 minutes |
| AI tools' settings | Cursor, Windsurf, VS Code (`mcp.json`), Claude Desktop, Claude Code, Gemini, Codex | When the agent starts and every 12 hours |
| Downloads: only programs, installers, archives, scripts and Office files with macros, at most 4 folders deep | Every person's `~/Downloads` | When the agent starts and every 12 hours |

NixGuard gets names, sizes, owners, dates and hashes, never what is in a file. Wazuh has no real-time watching on macOS.

macOS hides Downloads from background programs until a person allows it: System Settings > Privacy & Security > Full Disk
Access > +, then Command-Shift-G and `/Library/Ossec/bin/wazuh-syscheckd`. The setup says so at the end; the rest works
without it. Macs enrolled before this file existed don't have the list: run the setup again.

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
