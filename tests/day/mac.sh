#!/bin/bash
# TEST ONLY, never merge: an ordinary day on a Mac, then the log lines and command output our agent sends.
exec 2>&1
ports() { netstat -an | awk '{if ((/^(tcp|udp)/) && ($4 != "*.*") && ($5 == "*.*")) {print $1" "$4" "$5}}' | sort -u; }
ports > /tmp/p1
open -a "Google Chrome" https://example.com; open -a Safari https://www.wikipedia.org; open -a "System Settings"; open -a Terminal; open -a Mail
brew install --quiet tree; brew install --quiet --cask rectangle; open -a Rectangle
sudo true; sudo launchctl list >/dev/null; sudo softwareupdate -l
sudo sysadminctl -addUser dayuser -password "Aa1-$RANDOM$RANDOM"; dscl . -authonly dayuser wrong; su dayuser -c true </dev/null
hdiutil create -size 20m -fs HFS+ -volname DayApp /tmp/day.dmg; hdiutil attach -readonly /tmp/day.dmg
sudo systemsetup -setremotelogin on; ssh-keygen -q -t ed25519 -N '' -f /tmp/k; mkdir -p ~/.ssh; cat /tmp/k.pub >> ~/.ssh/authorized_keys; ssh -o StrictHostKeyChecking=no -i /tmp/k localhost true; ssh -o StrictHostKeyChecking=no -o BatchMode=yes nobodyhere@localhost true
for i in 1 2 3 4; do sleep 30; ports > /tmp/p; echo "PORTS look $i: $(diff /tmp/p1 /tmp/p | grep -c '^[<>]') lines changed"; diff /tmp/p1 /tmp/p | sed 's/^/PORTDIFF /'; cp /tmp/p /tmp/p1; done
sed 's/^/PORT2 /' /tmp/p1; df -P | sed 's/^/DF /'
sudo log show --last 40m --info --style syslog --predicate '(process == "sudo") or (process == "sessionlogoutd" and message contains "logout is complete.") or (process == "sshd") or (process == "tccd" and message contains "Update Access Record") or (message contains "SessionAgentNotificationCenter") or (process == "screensharingd" and message contains "Authentication") or (process == "securityd" and eventMessage contains "Session" and subsystem == "com.apple.securityd")' > /tmp/l
echo "LOGLINES $(wc -l < /tmp/l)"
cut -c1-600 /tmp/l | awk '{k=$0; sub(/^[0-9-]+ [0-9:.+-]+ +/,"",k); gsub(/0x[0-9a-f]+|[0-9A-Fa-f]{6,}|[0-9]+/,"#",k); n[k]++; if(!(k in f)) f[k]=$0} END {for (k in n) print "LOG " n[k] "\t" f[k]}' | sort -t' ' -k2 -nr | head -150
exit 0
