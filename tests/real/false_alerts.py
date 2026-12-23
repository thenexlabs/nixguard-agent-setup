#!/usr/bin/env python3
"""TEST ONLY, never merge: what a manager hears from a computer on which nothing is wrong."""
import collections, json, os, subprocess, sys, time
WIN = os.name == "nt"
LOG = r"C:\Program Files (x86)\ossec-agent\ossec.log" if WIN else "/var/ossec/logs/ossec.log"
VM = json.loads(os.environ["NIXGUARD_TEST_VM"])
def manager(*w):
    line = "bash /opt/nixguard-test/manager.sh " + " ".join("'" + x + "'" for x in w)
    return subprocess.run(VM, input=line.encode() + b"\n", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300).stdout.decode("utf-8", "replace").strip()
def wait(s, cond, every=10):
    end = time.time() + s
    while True:
        v = cond()
        if v or time.time() > end: return v
        time.sleep(every)
def log():
    subprocess.run([] if WIN else ["true"]) if not WIN else None
    return open(LOG, encoding="utf-8", errors="replace").read()
def scans(): return log().count("File integrity monitoring scan ended")
seen = 0
def report(title):
    global seen
    time.sleep(30)
    rows = [json.loads(x) for x in manager("all", str(seen)).splitlines() if x.startswith("{")]
    seen += len(rows)
    print(f"\n#### {time.strftime('%H:%M:%S')} {title}: {len(rows)} alerts", flush=True)
    for (lvl, rid, desc), n in collections.Counter((r["l"], r["r"], r["d"][:110]) for r in rows).most_common(45):
        print(f"  {n:6} level {lvl:2} rule {rid:6} {desc}")
    paths = collections.Counter()
    for r in rows:
        if r.get("p"):
            parts = r["p"].replace("\\", "/").split("/")
            paths[(r["e"], "/".join(parts[:6]))] += 1
    for (e, p), n in paths.most_common(40): print(f"       {n:6} {e:9} {p}")
    root = [r for r in rows if r["r"] == "510"]
    for (t, f), n in collections.Counter((r["t"].split("'")[0][:90] if r.get("f") is None else r["t"][:90], "/".join((r.get("f") or "").split("/")[:4])) for r in root).most_common(25): print(f"  rootcheck {n:6} {t} | {f}")
    print("       repeated:", len(root) - len({(r["t"], r.get("f")) for r in root}))
    for r in rows:
        if r.get("e") in ("modified", "deleted"): print(f"       {r['e']} {r['p']} [{r['a']}] rule {r['r']}")
    attrs = collections.Counter(r["a"] for r in rows if r.get("e") == "modified")
    print("       changed:", attrs.most_common(8), flush=True)
def look():
    b = scans(); t = time.time(); manager("scan", agent)
    ok = wait(1800, lambda: scans() > b); print(f"look ended: {bool(ok)} after {int(time.time()-t)}s", flush=True)
def sh(c, **k):
    r = subprocess.run(["powershell.exe", "-NoProfile", "-Command", c] if WIN else ["bash", "-c", c], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=900)
    print("$", c[:150].replace("\n", " "), "->", r.returncode, r.stdout.decode("utf-8", "replace")[-250:].strip(), flush=True)
agent = wait(300, lambda: next((l.split()[0] for l in manager("agent", sys.argv[1]).splitlines() if l.endswith(" active")), None))
print("agent", agent); assert agent
print("first look ended", bool(wait(2400, scans)), flush=True)
print("\n".join(l[:200] for l in log().splitlines() if "syscheck" in l and ("limit" in l or "WARN" in l or "ERR" in l or "ended" in l or "started" in l))[:5000])
report("setting the computer up and the first look")
time.sleep(240); report("four quiet minutes")
look(); report("a look with nothing done in between")
if WIN:
    sh(r"$u=$env:USERPROFILE; foreach($d in 'Documents','Desktop','Pictures','Downloads'){mkdir -Force $u\$d|Out-Null}; 'x'|sc $u\Documents\plan.docx; 'x'|sc $u\Desktop\notes.txt; 'x'|sc $u\Pictures\holiday.jpg; 'x'|sc $u\Downloads\invoice.pdf; 'x'|sc $u\Downloads\numbers.xlsx; rm $u\Downloads\numbers.xlsx")
    sh(r"$p=Start-Process 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe' -ArgumentList '--no-first-run','https://example.com' -PassThru; sleep 40; Stop-Process -Name msedge -Force -EA 0")
    sh("Start-Process notepad; sleep 5; Stop-Process -Name notepad -Force -EA 0; Get-ComputerInfo | Out-Null; ipconfig /all | Out-Null; whoami /all | Out-Null; net user | Out-Null; systeminfo | Out-Null")
    sh("choco install 7zip notepadplusplus -y --no-progress --force | select -Last 4")
    sh("Update-MpSignature; Get-MpComputerStatus | select AntivirusSignatureLastUpdated")
    sh("Restart-Service Spooler; Restart-Service WSearch -EA 0; gpupdate /force; w32tm /resync; git clone -q --depth 1 https://github.com/thenexlabs/nixguard-agent-setup $env:USERPROFILE\\repo; schtasks /query | Out-Null")
else:
    sh("apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --only-upgrade openssl curl bash; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq cowsay htop tree nginx | tail -2")
    sh("cd /home/runner && sudo -u runner bash -c 'mkdir -p Documents Downloads .config/app .mozilla/firefox/x; echo x > Documents/plan.odt; echo x > Downloads/invoice.pdf; echo x >> .bash_history; echo x > .config/app/state.json; echo x > .mozilla/firefox/x/cookies.sqlite; git clone -q --depth 1 https://github.com/thenexlabs/nixguard-agent-setup repo; sudo -n true; crontab -l; sudo ls /root >/dev/null'")
    sh("systemctl restart cron ssh nginx; systemctl daemon-reload; useradd -m testperson; passwd -d testperson; usermod -aG docker testperson; hostnamectl; timedatectl; logger hello; su - testperson -c true")
    sh("ssh-keygen -q -t ed25519 -N '' -f /tmp/k; mkdir -p /home/testperson/.ssh; cat /tmp/k.pub > /home/testperson/.ssh/authorized_keys; chown -R testperson: /home/testperson/.ssh; chmod 700 /home/testperson/.ssh; for i in 1 2 3; do ssh -o StrictHostKeyChecking=no -i /tmp/k testperson@127.0.0.1 true; done")
report("ordinary use, before the next look")
look(); report("the look after ordinary use")
if WIN:
    sh(r"'x' | sc 'C:\Program Files (x86)\ossec-agent\evil.exe'; ac 'C:\Program Files (x86)\ossec-agent\ossec.conf' '<!-- x -->'; 'x' | sc ($env:USERPROFILE + '\Downloads\setup.exe'); 'x' | sc 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\update.vbs'; ac C:\Windows\System32\drivers\etc\hosts '203.0.113.9 bank.example'; reg add HKLM\Software\Microsoft\Windows\CurrentVersion\Run /v updater /d C:\x.exe /f; New-Service EvilSvc -BinaryPathName C:\x.exe | Out-Null")
else:
    sh("""cd /home/runner; echo x >> .bashrc; mkdir -p .config/autostart .cache .git-test; echo x > .config/autostart/u.desktop; echo x > .cache/payload.py; cp /bin/true .cache/kworker; echo x > repo/.git/hooks/post-checkout; echo x >> repo/.git/config; cp /bin/true /usr/bin/newtool; echo '* * * * * root /x' > /etc/cron.d/x; echo x >> /home/testperson/.ssh/authorized_keys; echo '<?php' > /usr/share/nginx/html/x.php; echo 'eve ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/eve""")
look(); report("the look after hostile changes: each must be here")
look(); report("another look with nothing done")
manager("bundle")
