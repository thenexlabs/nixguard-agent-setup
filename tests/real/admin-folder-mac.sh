#!/bin/bash
# The same on a real Mac: a folder that root makes, and a file in it that one account may read.
bad=0; check() { if [ "$2" = 1 ]; then echo "ok   $1"; else echo "FAIL $1"; bad=1; fi; }
yes_no() { "$@" >/dev/null 2>&1 && echo 1 || echo 0; }; no() { "$@" >/dev/null 2>&1 && echo 0 || echo 1; }
me=$(id -un); base='/Library/Application Support'; d="$base/nixguard-test-folder"
ls -lde "$base" /private/var/db
sudo /bin/bash -c 'umask 077; mkdir "$1" && : > "$1/log" && chmod 711 "$1" && /bin/chmod +a "$2 allow read" "$1/log"; echo hello >> "$1/log"' _ "$d" "$me"
check 'root made it' "$(yes_no test -d "$d")"; ls -le "$d/log" 2>&1; sudo ls -lae "$d"
check 'the account that asked reads it' "$(yes_no cat "$d/log")"
check 'another account does not' "$(no sudo -u nobody cat "$d/log")"
check 'it cannot write' "$(no /bin/bash -c "echo x >> '$d/log'")"
check 'it cannot add' "$(no touch "$d/x")"
check 'it cannot delete' "$(no rm -f "$d/log")"
check 'it cannot change the rules' "$(no /bin/chmod 666 "$d/log")"
check 'it cannot take its place' "$(no mv "$d" "$base/other")"
check 'it cannot make one first' "$(no mkdir "$base/nixguard-test-first")"
sudo rm -rf "$d"
out=$(/usr/bin/osascript -e 'do shell script "printf '"'"'a\\nb \\303\\251\\n\\n<<end 0>>\\n'"'"'" without altering line endings' | od -c); echo "$out"
printf 'x' | /usr/bin/shasum -a 256 | cut -c1-64
/usr/bin/osascript -e 'do shell script "echo mid; echo err >&2; exit 0" with administrator privileges without altering line endings' < /dev/null & p=$!; sleep 8; kill $p 2>/dev/null; echo "admin syntax: $(wait $p; echo $?)"
exit $bad
