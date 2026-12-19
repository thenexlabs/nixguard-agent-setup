#!/bin/bash
# Checks mac/active-response/nixguard-harden.sh on any machine with bash and jq. Fakes stand in for defaults (a store of
# typed values per plist path), socketfilterfw, spctl, sysadminctl, fdesetup and uname; the script's files go under a
# fake root (NIXGUARD_HARDEN_ROOT). Nothing on this machine changes.
# Run: bash tests/mac-harden.test.sh
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SCRIPT="$ROOT/mac/active-response/nixguard-harden.sh"
FAILS=0; PASSES=0
bash -n "$SCRIPT" || { echo "FAIL: syntax"; exit 1; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
BIN="$WORK/bin"; FAKE="$WORK/fake"; FROOT="$WORK/root"; LOG="$WORK/active-responses.log"
mkdir -p "$BIN"
for t in jq date grep sed cat head tail awk tr mkdir rm basename cp mv touch ls sort find dirname cut; do ln -s "$(command -v $t)" "$BIN/$t"; done

# defaults: <read|read-type|write|delete> <plist path> <key> [-bool|-int|-string value]. Values live in
# $FAKE/defaults/<path with / as %>/<key>: the type on the first line, the value as defaults prints it on the second.
cat > "$BIN/defaults" <<'EOF'
#!/bin/bash
d="$FAKE/defaults/$(echo "$2" | sed 's|/|%|g')"; f="$d/$3"
case "$1" in
  read) [ -e "$f" ] || exit 1; tail -n +2 "$f"; echo ;;
  read-type) [ -e "$f" ] || exit 1; echo "Type is $(head -n 1 "$f")" ;;
  write)
    mkdir -p "$d"; echo "write $2 $3" >> "$FAKE/calls"
    [ "$3" = "${FAIL_WRITE:-}" ] && exit 1
    case "$4" in
      -bool) [ "$5" = "true" ] && printf 'boolean\n1' > "$f" || printf 'boolean\n0' > "$f" ;;
      -int) printf 'integer\n%s' "$5" > "$f" ;;
      -string) printf 'string\n%s' "$5" > "$f" ;;
    esac ;;
  delete) [ -e "$f" ] || exit 1; rm -f "$f" ;;
esac
EOF
cat > "$BIN/spctl" <<'EOF'
#!/bin/bash
case "$1" in
  --status) echo "assessments $(cat "$FAKE/gatekeeper")" ;;
  --master-enable) echo enabled > "$FAKE/gatekeeper" ;;
  --master-disable) [ -e "$FAKE/gatekeeper-needs-person" ] || echo disabled > "$FAKE/gatekeeper" ;;
esac
EOF
# sysadminctl prints to stderr, after a timestamp, as the real one does. Guest on/off also writes GuestEnabled.
cat > "$BIN/sysadminctl" <<'EOF'
#!/bin/bash
LW="$FAKE/defaults/$(echo "$FAKE_PREFS/com.apple.loginwindow" | sed 's|/|%|g')"
case "$1 $2" in
  "-guestAccount status") echo "2026-12-19 sysadminctl[1:2] Guest account $(cat "$FAKE/guest")." >&2 ;;
  "-guestAccount off") echo disabled > "$FAKE/guest"; mkdir -p "$LW"; printf 'boolean\n0' > "$LW/GuestEnabled" ;;
  "-guestAccount on") echo enabled > "$FAKE/guest"; mkdir -p "$LW"; printf 'boolean\n1' > "$LW/GuestEnabled" ;;
  "-smbGuestAccess status") echo "2026-12-19 sysadminctl[1:2] SMB guest access $(cat "$FAKE/smb")" >&2 ;;
  "-smbGuestAccess off") echo disabled > "$FAKE/smb" ;;
  "-smbGuestAccess on") echo enabled > "$FAKE/smb" ;;
esac
EOF
cat > "$BIN/fdesetup" <<'EOF'
#!/bin/bash
cat "$FAKE/filevault"
EOF
cat > "$BIN/uname" <<'EOF'
#!/bin/bash
cat "$FAKE/os"
EOF
chmod +x "$BIN"/defaults "$BIN"/spctl "$BIN"/sysadminctl "$BIN"/fdesetup "$BIN"/uname
FW="$FROOT/usr/libexec/ApplicationFirewall/socketfilterfw"

reset() {
    rm -rf "$FAKE" "$FROOT" "$LOG"; mkdir -p "$FAKE" "$FROOT/Library/Preferences" "$(dirname "$FW")"
    cat > "$FW" <<'EOF'
#!/bin/bash
case "$1" in
  --getglobalstate) [ "$(cat "$FAKE/fw")" = 1 ] && echo "Firewall is enabled. (State = 1)" || echo "Firewall is disabled. (State = 0)" ;;
  --getstealthmode) [ "$(cat "$FAKE/stealth")" = on ] && echo "Firewall stealth mode is on" || echo "Firewall stealth mode is off" ;;
  --setglobalstate) [ "$2" = on ] && echo 1 > "$FAKE/fw" || echo 0 > "$FAKE/fw" ;;
  --setstealthmode) echo "$2" > "$FAKE/stealth" ;;
esac
EOF
    chmod +x "$FW"
    echo 0 > "$FAKE/fw"; echo off > "$FAKE/stealth"; echo disabled > "$FAKE/gatekeeper"
    echo enabled > "$FAKE/guest"; echo enabled > "$FAKE/smb"; echo "FileVault is Off." > "$FAKE/filevault"; echo Darwin > "$FAKE/os"
    : > "$FAKE/calls"
    # A Mac as it often ships: GuestEnabled set, automatic checks on, security responses not written down yet.
    pref "$FROOT/Library/Preferences/com.apple.loginwindow" GuestEnabled boolean 1
    pref "$FROOT/Library/Preferences/com.apple.SoftwareUpdate" AutomaticCheckEnabled boolean 1
    pref "$FROOT/Library/Preferences/com.apple.SoftwareUpdate" AutomaticDownload boolean 0
}
pref() { local d; d="$FAKE/defaults/$(echo "$1" | sed 's|/|%|g')"; mkdir -p "$d"; printf '%s\n%s' "$3" "$4" > "$d/$2"; }
pref_value() { local f; f="$FAKE/defaults/$(echo "$1" | sed 's|/|%|g')/$2"; [ -e "$f" ] && tail -n +2 "$f" || echo "(absent)"; }
snapshot() {
    (cd "$FAKE" && find . -type f ! -name calls | sort | while read -r f; do echo "$f: $(cat "$f" | tr '\n' '|')"; done)
    (cd "$FROOT" && find . ! -path './Library/Ossec*' | sort)
}

run() { # <op> <fix> [run id]
    jq -cn --arg o "$1" --arg f "$2" --arg r "${3:-ngr-0123456789abcdef0123}" '{version:1,command:"add",parameters:{extra_args:[$o,$f,$r]}}' \
        | env -i PATH="$BIN" FAKE="$FAKE" FAKE_PREFS="$FROOT/Library/Preferences" FAIL_WRITE="${FAIL_WRITE:-}" NIXGUARD_AR_LOG="$LOG" NIXGUARD_HARDEN_ROOT="$FROOT" /bin/bash "$SCRIPT"
    STATUS=$?
}
result() {
    local line
    line=$(grep -E '^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} active-response/bin/nixguard-harden: \{' "$LOG" 2>/dev/null | tail -1)
    [ -n "$line" ] || { echo "(none)"; return; }
    echo "${line#*nixguard-harden: }" | jq -r ".$1"
}
check() { if [ "$2" = "$3" ]; then PASSES=$((PASSES + 1)); else FAILS=$((FAILS + 1)); echo "FAIL: $1: expected [$2], got [$3]"; fi; }
P="$FROOT/Library/Preferences"

# --- Every fix that changes something: apply, read back, apply again, undo to exactly what was there ---------------
for fix in mac-firewall mac-gatekeeper mac-auto-updates mac-guest-off mac-login-message; do
    reset; before=$(snapshot)
    run apply "$fix"
    check "$fix apply" applied "$(result nixguard.reason)"
    check "$fix result" success "$(result nixguard.result)"
    check "$fix target" "$fix" "$(result nixguard.target)"
    check "$fix run" ngr-0123456789abcdef0123 "$(result nixguard.run)"
    check "$fix exit" 0 "$STATUS"
    after=$(snapshot)
    run apply "$fix"
    check "$fix second apply" applied "$(result nixguard.reason)"
    check "$fix second apply changes nothing" "$after" "$(snapshot)"
    run undo "$fix"
    check "$fix undo" restored "$(result nixguard.reason)"
    check "$fix undo command" delete "$(result command)"
    check "$fix undo action" unharden "$(result nixguard.action)"
    check "$fix undo puts back exactly what was there" "$before" "$(snapshot)"
    check "$fix state forgotten" no "$([ -e "$FROOT/Library/Ossec/nixguard-harden/$fix" ] && echo yes || echo no)"
    run undo "$fix"
    check "$fix undo again" not-applied "$(result nixguard.reason)"
done

# What each one wrote.
reset; run apply mac-firewall
check "firewall on" 1 "$(cat "$FAKE/fw")"
check "stealth on" on "$(cat "$FAKE/stealth")"
reset; run apply mac-auto-updates
check "download on" 1 "$(pref_value "$P/com.apple.SoftwareUpdate" AutomaticDownload)"
check "security responses on" 1 "$(pref_value "$P/com.apple.SoftwareUpdate" ConfigDataInstall)"
check "critical updates on" 1 "$(pref_value "$P/com.apple.SoftwareUpdate" CriticalUpdateInstall)"
check "app store updates on" 1 "$(pref_value "$P/com.apple.commerce" AutoUpdate)"
check "macOS installs not added (absent passes)" "(absent)" "$(pref_value "$P/com.apple.SoftwareUpdate" AutomaticallyInstallMacOSUpdates)"
check "automatic check not rewritten" 0 "$(grep -c AutomaticCheckEnabled "$FAKE/calls")"
reset; run apply mac-guest-off
check "guest off" disabled "$(cat "$FAKE/guest")"
check "smb guest off" disabled "$(cat "$FAKE/smb")"
check "GuestEnabled read back" 0 "$(pref_value "$P/com.apple.loginwindow" GuestEnabled)"
run undo mac-guest-off
check "guest back on" enabled "$(cat "$FAKE/guest")"
reset; run apply mac-login-message
check "login message" "Authorized users only. All activity may be monitored and reported." "$(pref_value "$P/com.apple.loginwindow" LoginwindowText)"

# Firewall already on, stealth off: only stealth changes, and undo leaves the firewall on.
reset; echo 1 > "$FAKE/fw"
run apply mac-firewall
check "firewall on: stealth only" applied "$(result nixguard.reason)"
run undo mac-firewall
check "firewall stays on after undo" 1 "$(cat "$FAKE/fw")"
check "stealth back off" off "$(cat "$FAKE/stealth")"

# --- Already compliant ---------------------------------------------------------------------------------------------
reset; echo 1 > "$FAKE/fw"; echo on > "$FAKE/stealth"; before=$(snapshot)
run apply mac-firewall
check "firewall already compliant" already-compliant "$(result nixguard.reason)"
check "already compliant: unchanged" "$before" "$(snapshot)"
run undo mac-firewall
check "already compliant: nothing to undo" not-applied "$(result nixguard.reason)"
check "already compliant: still on" 1 "$(cat "$FAKE/fw")"
reset; echo enabled > "$FAKE/gatekeeper"; run apply mac-gatekeeper
check "gatekeeper already on" already-compliant "$(result nixguard.reason)"
reset; pref "$P/com.apple.loginwindow" LoginwindowText string "Property of Example Co"; run apply mac-login-message
check "existing login message kept" already-compliant "$(result nixguard.reason)"
check "existing login message text" "Property of Example Co" "$(pref_value "$P/com.apple.loginwindow" LoginwindowText)"

# --- FileVault: report only ----------------------------------------------------------------------------------------
reset; before=$(snapshot)
run apply mac-filevault
check "filevault off: needs a person" needs-person "$(result nixguard.reason)"
check "filevault off: failure" failure "$(result nixguard.result)"
check "filevault off: nothing changed" "$before" "$(snapshot)"
check "filevault off: no state" no "$([ -e "$FROOT/Library/Ossec/nixguard-harden/mac-filevault" ] && echo yes || echo no)"
echo "Encryption in progress: Percent completed = 40" > "$FAKE/filevault"; run apply mac-filevault
check "filevault encrypting" encrypting "$(result nixguard.reason)"
echo "FileVault is On." > "$FAKE/filevault"; run apply mac-filevault
check "filevault on" already-compliant "$(result nixguard.reason)"
run undo mac-filevault
check "filevault undo" not-applied "$(result nixguard.reason)"

# --- Refusals leave everything as it was ---------------------------------------------------------------------------
reset; mkdir -p "$FROOT/Library/Managed Preferences"; : > "$FROOT/Library/Managed Preferences/com.apple.SoftwareUpdate.plist"
pref "$FROOT/Library/Managed Preferences/com.apple.SoftwareUpdate" AutomaticDownload boolean 0
before=$(snapshot); run apply mac-auto-updates
check "profile owns updates" managed-by-profile "$(result nixguard.reason)"
check "profile: nothing changed" "$before" "$(snapshot)"
check "profile: no state" no "$([ -e "$FROOT/Library/Ossec/nixguard-harden/mac-auto-updates" ] && echo yes || echo no)"
reset; mkdir -p "$FROOT/Library/Managed Preferences"; : > "$FROOT/Library/Managed Preferences/com.apple.security.firewall.plist"
pref "$FROOT/Library/Managed Preferences/com.apple.security.firewall" EnableFirewall boolean 0
before=$(snapshot); run apply mac-firewall
check "profile owns firewall" managed-by-profile "$(result nixguard.reason)"
check "profile firewall: nothing changed" "$before" "$(snapshot)"
reset; rm -f "$FW"; run apply mac-firewall
check "no socketfilterfw" not-installed "$(result nixguard.reason)"
reset; echo Linux > "$FAKE/os"; run apply mac-firewall
check "not a Mac" unsupported-os "$(result nixguard.reason)"
reset; pref "$P/com.apple.commerce" AutoUpdate dict "{}"; before=$(snapshot); run apply mac-auto-updates
check "unexpected value type" state-unknown "$(result nixguard.reason)"
check "unexpected value type: nothing changed" "$before" "$(snapshot)"

# A write macOS refuses half way: what this run changed is put back.
reset; before=$(snapshot)
FAIL_WRITE=AutoUpdate run apply mac-auto-updates
check "write refused" change-failed "$(result nixguard.reason)"
check "write refused: put back" "$before" "$(snapshot)"
check "write refused: no state" no "$([ -e "$FROOT/Library/Ossec/nixguard-harden/mac-auto-updates" ] && echo yes || echo no)"

# Gatekeeper's undo on macOS 15 waits for a person; the saved state stays so the undo can run again.
reset; run apply mac-gatekeeper; : > "$FAKE/gatekeeper-needs-person"
run undo mac-gatekeeper
check "gatekeeper undo needs a person" needs-person "$(result nixguard.reason)"
check "gatekeeper still on" enabled "$(cat "$FAKE/gatekeeper")"
rm -f "$FAKE/gatekeeper-needs-person"; run undo mac-gatekeeper
check "gatekeeper undo once allowed" restored "$(result nixguard.reason)"
check "gatekeeper back off" disabled "$(cat "$FAKE/gatekeeper")"

# --- Input -------------------------------------------------------------------------------------------------------
reset
run remove mac-firewall; check "bad operation" invalid-operation "$(result nixguard.reason)"
run apply net-redirects; check "linux fix refused" unknown-fix "$(result nixguard.reason)"
check "unknown fix not echoed" "" "$(result nixguard.target)"
run apply 'mac-firewall; rm -rf /'; check "injection refused" unknown-fix "$(result nixguard.reason)"
run apply 'mac'; check "partial id refused" unknown-fix "$(result nixguard.reason)"
run apply mac-login-message 'ngr-XYZ","x":"'; check "bad run id dropped" "" "$(result nixguard.run)"
check "bad run id still runs" applied "$(result nixguard.reason)"

# Every reason the script can write is a plain word.
for r in $(grep -oE "(finish (success|failure) |refuse )[A-Za-z0-9-]+" "$SCRIPT" | awk '{print $NF}' | sort -u); do
    check "reason $r is a plain word" yes "$([[ "$r" =~ ^[a-z][a-z-]{0,40}$ ]] && echo yes || echo no)"
done

echo "mac-harden: $PASSES passed, $FAILS failed"
[ "$FAILS" -eq 0 ]
