#!/bin/bash
# TEST ONLY, never merge: an ordinary day on a Mac, then the log lines and command output our agent sends.
exec 2>&1 </dev/null
# No command may hold up the run.
t() { local n=$1; shift; perl -e 'alarm shift; exec @ARGV' "$n" "$@"; echo "done: $1 ($?) $(date +%T)"; }
ports() { netstat -an | awk '{if ((/^(tcp|udp)/) && ($4 != "*.*") && ($5 == "*.*")) {print $1" "$4" "$5}}' | sort -u; }
ports > /tmp/p1
t 20 open -a "Google Chrome" https://example.com; t 20 open -a Safari https://www.wikipedia.org; t 20 open -a "System Settings"; t 20 open -a Terminal; t 20 open -a Mail
t 150 brew install --quiet tree; t 150 brew install --quiet --cask rectangle; t 20 open -a Rectangle
sudo true; sudo launchctl list >/dev/null; t 60 sudo softwareupdate -l
t 40 sudo sysadminctl -addUser dayuser -password "Aa1-$RANDOM$RANDOM"; t 20 dscl . -authonly dayuser wrong; t 10 su dayuser -c true
t 60 hdiutil create -size 20m -fs HFS+ -volname DayApp /tmp/day.dmg; t 60 hdiutil attach -readonly /tmp/day.dmg
t 20 sudo systemsetup -setremotelogin on; ssh-keygen -q -t ed25519 -N '' -f /tmp/k; mkdir -p ~/.ssh; cat /tmp/k.pub >> ~/.ssh/authorized_keys; t 20 ssh -o StrictHostKeyChecking=no -i /tmp/k localhost true; t 20 ssh -o StrictHostKeyChecking=no -o BatchMode=yes nobodyhere@localhost true
for i in 1 2 3 4; do sleep 30; ports > /tmp/p; echo "PORTS look $i: $(diff /tmp/p1 /tmp/p | grep -c '^[<>]') lines changed"; diff /tmp/p1 /tmp/p | sed 's/^/PORTDIFF /'; cp /tmp/p /tmp/p1; done
sed 's/^/PORT2 /' /tmp/p1; df -P | sed 's/^/DF /'
t 240 sudo log show --last 15m --info --style syslog --predicate '(process == "sudo") or (process == "sessionlogoutd" and message contains "logout is complete.") or (process == "sshd") or (process == "tccd" and message contains "Update Access Record") or (message contains "SessionAgentNotificationCenter") or (process == "screensharingd" and message contains "Authentication") or (process == "securityd" and eventMessage contains "Session" and subsystem == "com.apple.securityd")' > /tmp/l
echo "LOGLINES $(wc -l < /tmp/l)"
cut -c1-600 /tmp/l | awk '{k=$0; sub(/^[0-9-]+ [0-9:.+-]+ +/,"",k); gsub(/0x[0-9a-f]+|[0-9A-Fa-f]{6,}|[0-9]+/,"#",k); n[k]++; if(!(k in f)) f[k]=$0} END {for (k in n) print "LOG " n[k] "\t" f[k]}' | sort -t' ' -k2 -nr | head -150
exit 0
