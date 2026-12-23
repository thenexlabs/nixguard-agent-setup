#!/bin/bash
# TEST ONLY, never merge: an ordinary day on a Linux computer, then the log lines and command output our agent sends.
exec 2>&1; export DEBIAN_FRONTEND=noninteractive
S=$(date '+%F %T')
ports() { netstat -tulpn | sed 's/\([[:alnum:]]\+\)\ \+[[:digit:]]\+\ \+[[:digit:]]\+\ \+\(.*\):\([[:digit:]]*\)\ \+\([0-9\.\:\*]\+\).\+\ \([[:digit:]]*\/[[:alnum:]\-]*\).*/\1 \2 == \3 == \4 \5/' | sort -k 4 -g | sed 's/ == \(.*\) ==/:\1/' | sed 1,2d; }
apt-get update -qq; apt-get install -y -qq net-tools >/dev/null
ports > /tmp/p1
apt-get install -y -qq --only-upgrade openssl curl bash openssh-server systemd libc6 | tail -1
apt-get install -y -qq htop nginx postgresql cups avahi-daemon >/dev/null; apt-get remove -y -qq htop >/dev/null
snap install hello-world; snap install core22
for i in 1 2 3; do docker run --rm -d -p 80$i$i:80 --name w$i nginx:alpine; done; docker network create day; sleep 5; docker rm -f w1 w2 w3; docker network rm day
useradd -m dayuser; echo "dayuser:Aa1-$RANDOM$RANDOM" | chpasswd; usermod -aG docker dayuser
su - runner -c 'echo wrong | su dayuser -c true; sudo ls >/dev/null; (crontab -l 2>/dev/null; echo "0 3 * * * /home/runner/backup.sh") | crontab -; systemctl --user status >/dev/null'
echo '* * * * * root true' > /etc/cron.d/day; sleep 1
rm -f /tmp/k /tmp/k.pub; ssh-keygen -q -t ed25519 -N '' -f /tmp/k; mkdir -p /home/dayuser/.ssh; cat /tmp/k.pub > /home/dayuser/.ssh/authorized_keys; chown -R dayuser: /home/dayuser/.ssh; chmod 700 /home/dayuser/.ssh
systemctl start ssh; ssh -o StrictHostKeyChecking=no -i /tmp/k dayuser@127.0.0.1 true; ssh -o StrictHostKeyChecking=no -o BatchMode=yes nobodyhere@127.0.0.1 true
timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/22; sleep 1'; nc -z 127.0.0.1 22
sudo -u runner bash -c 'nohup google-chrome --headless=new --no-first-run --remote-debugging-port=0 https://example.com >/dev/null 2>&1 & sleep 20; pkill chrome'
systemctl restart cron ssh nginx postgresql cups systemd-resolved systemd-timesyncd NetworkManager 2>/dev/null; systemctl daemon-reload; timedatectl set-ntp false; date -s '+2 seconds'; timedatectl set-ntp true
systemctl start apt-daily.service apt-daily-upgrade.service fwupd-refresh.service logrotate.service man-db.service motd-news.service fstrim.service 2>/dev/null; run-parts /etc/cron.daily
python3 -c 'import os; os.kill(os.getpid(), 11)'; sleep 45
ports > /tmp/p2
echo "PORTS changed: $(diff /tmp/p1 /tmp/p2 | grep -c '^[<>]')"; sed 's/^/PORT1 /' /tmp/p1; sed 's/^/PORT2 /' /tmp/p2
df -P | sed 's/^/DF /'
echo "JOURNAL since boot $(journalctl -q | wc -l), during the day $(journalctl -q --since "$S" | wc -l)"
# One line of each kind, with how often it came: numbers and ids aside.
journalctl -q -o short | cut -c1-600 | awk '{k=$0; sub(/^[A-Z][a-z]+ +[0-9]+ [0-9:]+ [^ ]+ /,"",k); gsub(/[0-9a-f]{6,}|[0-9]+/,"#",k); n[k]++; if(!(k in f)) f[k]=$0} END {for (k in n) print "LOG " n[k] "\t" f[k]}' | sort -t' ' -k2 -nr
sed 's/^/DPKG /' /var/log/dpkg.log | awk '{k=$4" "$5; if (n[k]++<6) print}'; echo "DPKG lines today: $(grep -c "^$(date +%F)" /var/log/dpkg.log), installed: $(grep "^$(date +%F)" /var/log/dpkg.log | grep -c 'status installed'), half-configured: $(grep "^$(date +%F)" /var/log/dpkg.log | grep -c 'status half-configured')"
exit 0
