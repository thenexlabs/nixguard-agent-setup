#!/bin/bash
# Checks for linux/active-response/nixguard-patch.sh. The script runs with a PATH that holds fake apt-get, apt-cache,
# apt-mark, dpkg, dpkg-query and df (state in a temp dir) and a fake root (NIXGUARD_PATCH_ROOT), so nothing on this
# machine changes. Each failure the fake apt prints is a message real apt prints for that cause.
# Run: bash tests/linux-patch.test.sh   (needs bash, jq, dpkg for version comparison, flock)
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SCRIPT="$ROOT/linux/active-response/nixguard-patch.sh"
FAILS=0; PASSES=0
for tool in jq dpkg flock; do command -v "$tool" >/dev/null 2>&1 || { echo "missing $tool"; exit 2; }; done
bash -n "$SCRIPT" || { echo "FAIL: syntax"; exit 1; }
REAL_DPKG=$(command -v dpkg)

WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
FAKE_BIN="$WORK/bin"; mkdir -p "$FAKE_BIN"

# --- Fakes ---------------------------------------------------------------------------------------------------------
# State: installed (version, absent = not installed), candidate, holds, df_kb, clean_frees, and two queues of
# failures (install.fail, update.fail): each line "<exit code>|<message>" is used once, first line first.
cat > "$FAKE_BIN/apt-get" <<'EOF'
#!/bin/bash
echo "apt-get $*" >> "$FAKE_STATE/calls"
pop() { # <queue>: prints the message and exits with its code when the queue has a line
    local q="$FAKE_STATE/$1"; [ -s "$q" ] || return 0
    local line; line=$(head -1 "$q"); sed -i 1d "$q"
    echo "${line#*|}"; exit "${line%%|*}"
}
case " $* " in
  *" update "*) pop update.fail; [ -e "$FAKE_STATE/update.warn" ] && cat "$FAKE_STATE/update.warn"; exit 0 ;;
  *" clean "*) [ -e "$FAKE_STATE/clean_frees" ] && echo 9999999 > "$FAKE_STATE/df_kb"; exit 0 ;;
  *" -f install "*) exit 0 ;;
  *" --only-upgrade "*)
    pop install.fail
    c=$(cat "$FAKE_STATE/candidate"); i=$(cat "$FAKE_STATE/installed")
    if dpkg --compare-versions "$c" gt "$i"; then echo "$c" > "$FAKE_STATE/installed"; echo "Setting up pkg ($c) ..."
    else echo "pkg is already the newest version ($i)."; fi
    exit 0 ;;
esac
exit 0
EOF
cat > "$FAKE_BIN/apt-cache" <<'EOF'
#!/bin/bash
echo "  Installed: $(cat "$FAKE_STATE/installed" 2>/dev/null || echo '(none)')"; echo "  Candidate: $(cat "$FAKE_STATE/candidate")"
EOF
cat > "$FAKE_BIN/apt-mark" <<'EOF'
#!/bin/bash
[ "$1" = "showhold" ] && cat "$FAKE_STATE/holds" 2>/dev/null; exit 0
EOF
cat > "$FAKE_BIN/dpkg" <<EOF
#!/bin/bash
if [ "\$1" = "--compare-versions" ]; then exec "$REAL_DPKG" "\$@"; fi
echo "dpkg \$*" >> "\$FAKE_STATE/calls"; exit 0
EOF
cat > "$FAKE_BIN/dpkg-query" <<'EOF'
#!/bin/bash
[ -e "$FAKE_STATE/installed" ] || { echo "dpkg-query: no packages found" >&2; exit 1; }
printf 'ii  %s' "$(cat "$FAKE_STATE/installed")"
EOF
cat > "$FAKE_BIN/df" <<'EOF'
#!/bin/bash
echo "Filesystem 1024-blocks Used Available Capacity Mounted on"; echo "/dev/sda1 100 1 $(cat "$FAKE_STATE/df_kb") 1% /"
EOF
cat > "$FAKE_BIN/sleep" <<'EOF'
#!/bin/bash
echo "sleep $*" >> "$FAKE_STATE/calls"
EOF
chmod +x "$FAKE_BIN"/*
for t in bash jq date sed grep awk head tail tr cut cat rm mkdir seq flock timeout printf; do
    # /usr/bin first: a shell wrapper earlier on PATH (an alias tool, a guard) is not the command itself.
    src="/usr/bin/$t"; [ -x "$src" ] || src="/bin/$t"; [ -x "$src" ] || src=$(command -v "$t")
    ln -sf "$src" "$FAKE_BIN/$t" 2>/dev/null
done

# A fresh host: Ubuntu, openssl 3.0.2-0ubuntu1.10 installed, 3.0.2-0ubuntu1.12 available, plenty of disk.
new_host() {
    export FAKE_STATE="$WORK/state.$RANDOM$RANDOM"; FAKE_ROOT="$WORK/root.$RANDOM$RANDOM"
    mkdir -p "$FAKE_STATE" "$FAKE_ROOT/etc" "$FAKE_ROOT/var/lib/apt/lists/partial"
    printf 'ID=ubuntu\nID_LIKE=debian\n' > "$FAKE_ROOT/etc/os-release"
    echo 3.0.2-0ubuntu1.10 > "$FAKE_STATE/installed"; echo 3.0.2-0ubuntu1.12 > "$FAKE_STATE/candidate"
    echo 9999999 > "$FAKE_STATE/df_kb"; : > "$FAKE_STATE/calls"
    LOG="$FAKE_STATE/ar.log"
}
run() { # <op> <package> [fixed] [run id]
    local args; args=$(jq -cn --arg op "$1" --arg p "$2" --arg r "${4:-ngr-0123456789abcdef0123}" --arg f "${3:--}" '[$op,$p,$r,$f]')
    echo "{\"command\":\"add\",\"parameters\":{\"extra_args\":$args,\"program\":\"active-response/bin/nixguard-patch.sh\"}}" \
        | env -i PATH="$FAKE_BIN" FAKE_STATE="$FAKE_STATE" NIXGUARD_AR_LOG="$LOG" NIXGUARD_PATCH_ROOT="$FAKE_ROOT" NIXGUARD_PATCH_WAIT=0 \
            /bin/bash "$SCRIPT"
    STATUS=$?
    RESULT=$(grep -o 'active-response/bin/nixguard-patch: {.*}' "$LOG" | tail -1 | sed 's/^[^{]*//')
}
field() { echo "$RESULT" | jq -r ".nixguard.$1" 2>/dev/null; }
calls() { grep -c -- "$1" "$FAKE_STATE/calls"; }
check() { # <name> <condition...>
    local name="$1"; shift
    if "$@"; then PASSES=$((PASSES + 1)); else FAILS=$((FAILS + 1)); echo "FAIL: $name"; echo "  result: $RESULT"; fi
}
expect() { # <name> <result> <reason> [healed]
    check "$1: result $2" [ "$(field result)" = "$2" ]
    check "$1: reason $3 (got $(field reason))" [ "$(field reason)" = "$3" ]
    if [ "$2" = success ]; then check "$1: exit 0" [ "$STATUS" -eq 0 ]; else check "$1: exit 1" [ "$STATUS" -eq 1 ]; fi
    [ $# -ge 4 ] && check "$1: healed '$4' (got '$(field healed)')" [ "$(field healed)" = "$4" ]
    return 0
}
queue() { echo "$2" >> "$FAKE_STATE/$1"; }
LOCK_MSG='100|E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 1234 (unattended-upgr)'

# --- Patch, no trouble ------------------------------------------------------------------------------------------
new_host; run patch openssl 3.0.2-0ubuntu1.12
expect "patch" success patched ""
check "patch: installed version read back" [ "$(field installed)" = "3.0.2-0ubuntu1.12" ]
check "patch: run id echoed" [ "$(field run)" = "ngr-0123456789abcdef0123" ]
check "patch: action, target, mode" [ "$(field action) $(field target) $(field mode)" = "patch openssl patch" ]
check "patch: only-upgrade, no-remove, keeps config" grep -q -- "install --only-upgrade --no-remove -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold openssl" "$FAKE_STATE/calls"

new_host; touch "$FAKE_ROOT/var/run/reboot-required" 2>/dev/null || { mkdir -p "$FAKE_ROOT/var/run"; touch "$FAKE_ROOT/var/run/reboot-required"; }
run patch openssl 3.0.2-0ubuntu1.11
expect "reboot pending" success patched-reboot-required

new_host; run patch openssl
expect "no fixed version" success patched

new_host; echo 3.0.2-0ubuntu1.12 > "$FAKE_STATE/installed"; run heal openssl 3.0.2-0ubuntu1.11
expect "already patched" success already-patched
check "already patched: apt never ran" [ "$(calls apt-get)" -eq 0 ]

new_host; echo 3.0.2-0ubuntu1.10 > "$FAKE_STATE/candidate"; run patch openssl
expect "nothing newer, no fixed version" success already-current

# --- Reported, never repaired -------------------------------------------------------------------------------------
new_host; rm "$FAKE_STATE/installed"; run heal openssl 3.0.2-0ubuntu1.12
expect "not installed" failure not-installed
check "not installed: never installs" [ "$(calls apt-get)" -eq 0 ]

new_host; echo openssl > "$FAKE_STATE/holds"; run heal openssl 3.0.2-0ubuntu1.12
expect "held" failure held
check "held: never upgraded or unheld" [ "$(calls apt-get)" -eq 0 ]

new_host; echo 3.0.2-0ubuntu1.11 > "$FAKE_STATE/candidate"; run heal openssl 3.0.2-0ubuntu1.12
expect "fix not in repositories" failure no-fix-available
check "no fix: version still read back" [ "$(field installed)" = "3.0.2-0ubuntu1.11" ]

new_host; queue update.fail '100|W: GPG error: http://repo.example stable InRelease: The following signatures couldn'"'"'t be verified because the public key is not available: NO_PUBKEY 0123456789ABCDEF'
run heal openssl 3.0.2-0ubuntu1.12
expect "untrusted repository" failure repo-untrusted
check "untrusted: one update, no key added" [ "$(calls 'apt-get')" -eq 1 ]

new_host; echo "W: GPG error: http://repo.example stable InRelease: NO_PUBKEY 0123456789ABCDEF" > "$FAKE_STATE/update.warn"
echo 3.0.2-0ubuntu1.10 > "$FAKE_STATE/candidate"; run heal openssl 3.0.2-0ubuntu1.12
expect "fix missing because a source is untrusted" failure repo-untrusted

new_host; queue install.fail '100|E: Packages need to be removed but remove is disabled.'; run heal openssl 3.0.2-0ubuntu1.12
expect "needs removal" failure needs-removal

new_host; queue install.fail '100|E: Sub-process /usr/bin/dpkg returned an error code (1)'; run heal openssl 3.0.2-0ubuntu1.12
expect "unknown failure" failure upgrade-failed

# --- Patch mode diagnoses and stops -----------------------------------------------------------------------------
new_host; queue install.fail "$LOCK_MSG"; run patch openssl 3.0.2-0ubuntu1.12
expect "patch mode, lock" failure lock-held ""
check "patch mode: no wait, no retry" [ "$(calls sleep) $(calls only-upgrade)" = "0 1" ]

new_host; queue install.fail "100|E: dpkg was interrupted, you must manually run 'dpkg --configure -a' to correct the problem."
run patch openssl 3.0.2-0ubuntu1.12
expect "patch mode, interrupted" failure dpkg-interrupted
check "patch mode: dpkg never reconfigured" [ "$(calls 'dpkg --configure')" -eq 0 ]

# --- Heal repairs and retries ------------------------------------------------------------------------------------
new_host; queue install.fail "$LOCK_MSG"; queue install.fail "$LOCK_MSG"; run heal openssl 3.0.2-0ubuntu1.12
expect "heal, lock twice" success patched lock-held
check "heal lock: waited twice, three tries" [ "$(calls sleep) $(calls only-upgrade)" = "2 3" ]

new_host; for i in $(seq 1 12); do queue install.fail "$LOCK_MSG"; done; run heal openssl 3.0.2-0ubuntu1.12
expect "heal, lock never released" failure lock-held lock-held
check "heal lock: gives up after 8 waits" [ "$(calls sleep)" -eq 8 ]

new_host; queue install.fail "100|E: dpkg was interrupted, you must manually run 'dpkg --configure -a' to correct the problem."
run heal openssl 3.0.2-0ubuntu1.12
expect "heal, interrupted" success patched dpkg-interrupted
check "heal interrupted: dpkg --configure -a ran" [ "$(calls 'dpkg --configure -a')" -eq 1 ]

new_host; for i in 1 2; do queue install.fail "100|E: dpkg was interrupted, you must manually run 'dpkg --configure -a' to correct the problem."; done
run heal openssl 3.0.2-0ubuntu1.12
expect "heal, interrupted again after repair" failure dpkg-interrupted dpkg-interrupted
check "heal: one repair per cause" [ "$(calls 'dpkg --configure -a')" -eq 1 ]

new_host; queue install.fail "100|E: Unmet dependencies. Try 'apt --fix-broken install' with no packages (or specify a solution)."
run heal openssl 3.0.2-0ubuntu1.12
expect "heal, broken deps" success patched broken-deps
check "heal broken: -f install never removes" grep -q -- "apt-get -f install -y --no-remove" "$FAKE_STATE/calls"

new_host; echo 1000 > "$FAKE_STATE/df_kb"; touch "$FAKE_STATE/clean_frees"; run heal openssl 3.0.2-0ubuntu1.12
expect "heal, disk low" success patched disk-full
check "heal disk: apt-get clean ran" [ "$(calls 'apt-get clean')" -eq 1 ]

new_host; echo 1000 > "$FAKE_STATE/df_kb"; run heal openssl 3.0.2-0ubuntu1.12
expect "heal, disk still low after clean" failure disk-full disk-full
check "heal disk: no upgrade attempted" [ "$(calls only-upgrade)" -eq 0 ]

new_host; echo 1000 > "$FAKE_STATE/df_kb"; run patch openssl 3.0.2-0ubuntu1.12
expect "patch mode, disk low" failure disk-full
check "patch mode disk: nothing cleaned" [ "$(calls 'apt-get clean')" -eq 0 ]

new_host; queue update.fail '100|E: Failed to fetch http://archive.ubuntu.com/ubuntu/dists/jammy-security/main/binary-amd64/by-hash/SHA256/abc  Hash Sum mismatch'
touch "$FAKE_ROOT/var/lib/apt/lists/partial/stale"; run heal openssl 3.0.2-0ubuntu1.12
expect "heal, index corrupt" success patched index-corrupt
check "heal index: partial lists removed" [ ! -e "$FAKE_ROOT/var/lib/apt/lists/partial/stale" ]

new_host; queue update.fail '100|E: Failed to fetch http://archive.ubuntu.com/ubuntu/dists/jammy/InRelease  Temporary failure resolving archive.ubuntu.com'
run heal openssl 3.0.2-0ubuntu1.12
expect "heal, mirror down once" success patched repo-unreachable

new_host; for i in 1 2 3; do queue update.fail '100|E: Failed to fetch http://archive.ubuntu.com/ubuntu/dists/jammy/InRelease  Temporary failure resolving archive.ubuntu.com'; done
run heal openssl 3.0.2-0ubuntu1.12
expect "heal, mirror stays down" failure repo-unreachable repo-unreachable

new_host; queue install.fail "$LOCK_MSG"; queue install.fail "100|E: dpkg was interrupted, you must manually run 'dpkg --configure -a' to correct the problem."
run heal openssl 3.0.2-0ubuntu1.12
expect "heal, two causes in a row" success patched "lock-held,dpkg-interrupted"

# --- Refused requests --------------------------------------------------------------------------------------------
for bad in "-oAPT::Get::Assume-Yes" "openssl;id" 'openssl $(id)' "OpenSSL" "a"; do
    new_host; run heal "$bad" 3.0.2-0ubuntu1.12
    expect "refused package '$bad'" failure invalid-package
    check "refused package '$bad': apt never ran" [ "$(calls apt-get)" -eq 0 ]
    check "refused package '$bad': not echoed" [ "$(field target)" = "" ]
done
new_host; run upgrade openssl; expect "refused operation" failure invalid-operation
new_host; run heal openssl '1.0;reboot'; expect "refused version" failure invalid-version
new_host; run heal wazuh-agent 4.9.0; expect "Wazuh agent protected" failure protected-package
new_host; printf 'ID=fedora\n' > "$FAKE_ROOT/etc/os-release"; run heal openssl 3.0.2; expect "Fedora not yet" failure unsupported-os
new_host; run patch openssl 3.0.2-0ubuntu1.12 'ngr-x"};touch /tmp/x'
check "bad run id dropped" [ "$(field run)" = "" ]
check "result line is JSON" bash -c "echo '$RESULT' | jq -e .nixguard >/dev/null"

echo "$PASSES passed, $FAILS failed"
[ "$FAILS" -eq 0 ]
