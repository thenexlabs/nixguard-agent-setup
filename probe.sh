set -u
sw_vers; csrutil status
sudo sqlite3 "/Library/Application Support/com.apple.TCC/TCC.db" "select service, client, auth_value from access where service like '%AllFiles%' or service like '%Downloads%'"
echo "user db:"; sqlite3 "$HOME/Library/Application Support/com.apple.TCC/TCC.db" "select service, client, auth_value from access where service like '%Files%' or service like '%Folder%' or service like '%AppData%'"
mkdir -p ~/Downloads ~/Library/LaunchAgents ~/.cursor "$HOME/Library/Application Support/Claude"
echo x > ~/Downloads/a.dmg; echo x > ~/Library/LaunchAgents/a.plist; echo x > ~/.cursor/mcp.json; echo x > "$HOME/Library/Application Support/Claude/claude_desktop_config.json"
cat > p.c <<'C'
#include <stdio.h>
#include <dirent.h>
#include <errno.h>
#include <string.h>
int main(int c, char **v) { char p[999]; const char *d[] = {"Downloads","Documents","Library/LaunchAgents",".cursor","Library/Application Support/Claude"}; const char *f[] = {"Downloads/a.dmg",".cursor/mcp.json","Library/Application Support/Claude/claude_desktop_config.json"};
 for (int i=0;i<5;i++){ snprintf(p,999,"/Users/runner/%s",d[i]); DIR *x=opendir(p); int n=0; if(x) while(readdir(x)) n++; printf("dir %s: %s (%d entries)\n",d[i],x?"ok":strerror(errno),n);} 
 for (int i=0;i<3;i++){ snprintf(p,999,"/Users/runner/%s",f[i]); FILE *x=fopen(p,"r"); printf("file %s: %s\n",f[i],x?"ok":strerror(errno)); } return 0; }
C
sudo mkdir -p /opt/probe; cc -o /tmp/p p.c; sudo cp /tmp/p /opt/probe/p
printf '#!/bin/sh\n/opt/probe/p\n' | sudo tee /opt/probe/launcher.sh; sudo chmod 755 /opt/probe/launcher.sh
job() { # <label> <program>
  sudo tee /Library/LaunchDaemons/$1.plist >/dev/null <<P
<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>Label</key><string>$1</string><key>ProgramArguments</key><array>$2</array><key>RunAtLoad</key><true/><key>StandardOutPath</key><string>/tmp/$1.out</string><key>StandardErrorPath</key><string>/tmp/$1.out</string></dict></plist>
P
  sudo launchctl load /Library/LaunchDaemons/$1.plist; sleep 25; echo "== $1"; cat /tmp/$1.out; }
echo "== from this shell"; sudo /opt/probe/p
job probe.direct "<string>/opt/probe/p</string>"
job probe.sh "<string>/bin/sh</string><string>/opt/probe/launcher.sh</string>"
A=intel64; [ "$(uname -m)" = arm64 ] && A=arm64
curl -fsS -o a.pkg https://packages.wazuh.com/4.x/macos/wazuh-agent-4.7.4-1.$A.pkg; sudo installer -pkg a.pkg -target / >/dev/null
cat /Library/LaunchDaemons/com.wazuh.agent.plist; sudo cat /Library/StartupItems/WAZUH/launcher.sh; sudo codesign -dv /Library/Ossec/bin/wazuh-syscheckd 2>&1 | head -5
