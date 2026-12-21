#!/bin/bash
# Wazuh Active Response script: applies or undoes one NixGuard endpoint hardening fix on macOS (13 Ventura and later).
# NixGuard runs it as "!nixguard-harden.sh" with extra_args [apply|undo, <fix id>, <run id>].
#
# Same contract as the Linux script (linux/active-response/nixguard-harden.sh). Nothing from the request reaches a
# command: the fix id selects a function here, and anything else is refused. Every fix:
#   - checks first: when the setting is already in place and NixGuard did not put it there, it changes nothing and
#     reports "already-compliant";
#   - changes only what its CIS checks read, and only what fails;
#   - saves what it changes, the first time it runs, under $STATE_DIR/<fix id>/ (each preference value and its type, or
#     that it did not exist; the firewall, Gatekeeper and guest states), so "undo" puts back exactly what was there;
#   - reads the change back, so "success" means the setting is in place, not only that a command returned;
#   - never turns a security feature off (only undo puts back what the owner had) and never touches user files;
#   - refuses, with a fixed reason word, when a configuration profile (MDM) owns the setting, since a local change
#     would not stick, and when the change needs a person at the Mac (turning FileVault on: NixGuard only reports it);
#   - writes one result line to active-responses.log (same shape as the Linux script), which the NixGuard manager rules
#     (manager/nixguard_ar_rules.xml, 100914-100917) store and the NixGuard app reads back.
# Screen lock is not here on purpose: since macOS 10.13 "require password after sleep or screen saver" is a per-user
# setting only that user (or a configuration profile) can change; root cannot set it from a script.
#
# Tests: tests/mac-harden.test.sh runs every fix against a fake root (NIXGUARD_HARDEN_ROOT) and fake defaults,
# socketfilterfw, spctl, sysadminctl and fdesetup.

LOG_FILE="${NIXGUARD_AR_LOG:-/Library/Ossec/logs/active-responses.log}"
R="${NIXGUARD_HARDEN_ROOT:-}"
STATE_DIR="$R/Library/Ossec/nixguard-harden"
PREFS="$R/Library/Preferences"
MANAGED="$R/Library/Managed Preferences"
SOCKETFILTERFW="$R/usr/libexec/ApplicationFirewall/socketfilterfw"
# The system tools come after whatever PATH Wazuh gives (the tests put their fakes first).
PATH="${PATH:+$PATH:}/usr/bin:/bin:/usr/sbin:/sbin"

OP=""; FIX=""; RUN_ID=""; REFUSAL=""

log_msg() { echo "$(date '+%Y/%m/%d %H:%M:%S') nixguard-harden: $1" >> "$LOG_FILE"; }

# OP, FIX and RUN_ID are validated (or empty) before this is called; the reason is a fixed word from this file.
emit_result() { # <success|failure> <reason>
    local action="harden" command="add"
    [ "$OP" = "undo" ] && { action="unharden"; command="delete"; }
    echo "$(date '+%Y/%m/%d %H:%M:%S') active-response/bin/nixguard-harden: {\"version\":1,\"command\":\"$command\",\"parameters\":{\"program\":\"nixguard-harden\"},\"nixguard\":{\"action\":\"$action\",\"target\":\"$FIX\",\"run\":\"$RUN_ID\",\"result\":\"$1\",\"reason\":\"$2\"}}" >> "$LOG_FILE"
}
finish() { # <success|failure> <reason>
    emit_result "$1" "$2"
    [ "$1" = "success" ] && exit 0 || exit 1
}
refuse() { REFUSAL="$1"; return 1; }

# extra_args[i] from the Wazuh input. jq when it is installed (macOS 15 ships it), otherwise macOS's own JavaScript.
json_arg() { # <json> <index>
    if command -v jq >/dev/null 2>&1; then
        echo "$1" | jq -r --argjson i "$2" '.parameters.extra_args[$i] // empty | strings'
    else
        osascript -l JavaScript -e 'function run(a){try{var v=JSON.parse(a[0]).parameters.extra_args[+a[1]];return typeof v==="string"?v:""}catch(e){return ""}}' "$1" "$2" 2>/dev/null
    fi
}

# --- Preferences --------------------------------------------------------------------------------------------------
# The value macOS uses: a configuration profile's (Managed Preferences) wins over /Library/Preferences, as for the
# NSUserDefaults reads the CIS checks make. Prints nothing when neither has the key.
pref_get() { # <domain> <key>
    if [ -e "$MANAGED/$1.plist" ] && defaults read "$MANAGED/$1" "$2" 2>/dev/null; then return 0; fi
    defaults read "$PREFS/$1" "$2" 2>/dev/null
}
pref_managed() { [ -e "$MANAGED/$1.plist" ] && defaults read "$MANAGED/$1" "$2" >/dev/null 2>&1; }

# Saves a preference once (its type and value, or that it did not exist); a second apply keeps the original.
save_pref() { # <fix> <domain> <key>
    local dir="$STATE_DIR/$1/prefs" f type value
    f="$dir/$2%$3"; mkdir -p "$dir"
    [ -e "$f" ] && return 0
    if ! value=$(defaults read "$PREFS/$2" "$3" 2>/dev/null); then echo absent > "$f"; return 0; fi
    type=$(defaults read-type "$PREFS/$2" "$3" 2>/dev/null | awk '{print $3}')
    case "$type" in boolean|integer|string) printf '%s\n%s' "$type" "$value" > "$f" ;; *) refuse state-unknown ;; esac
}
# Sets a preference after saving what was there.
set_pref() { # <fix> <domain> <key> <-bool|-int|-string> <value>
    save_pref "$1" "$2" "$3" || return 1
    defaults write "$PREFS/$2" "$3" "$4" "$5" || return 1
}
restore_prefs() { # <fix>
    local dir="$STATE_DIR/$1/prefs" f name domain key type value
    [ -d "$dir" ] || return 0
    for f in "$dir"/*; do
        [ -e "$f" ] || continue
        name=$(basename "$f"); domain="${name%%%*}"; key="${name#*%}"
        type=$(head -n 1 "$f")
        if [ "$type" = "absent" ]; then defaults delete "$PREFS/$domain" "$key" >/dev/null 2>&1; continue; fi
        value=$(tail -n +2 "$f")
        case "$type" in
            boolean) [ "$value" = "1" ] && defaults write "$PREFS/$domain" "$key" -bool true || defaults write "$PREFS/$domain" "$key" -bool false ;;
            integer) defaults write "$PREFS/$domain" "$key" -int "$value" ;;
            string) defaults write "$PREFS/$domain" "$key" -string "$value" ;;
        esac
    done
}
# A state word saved once (on, off, enabled ...), for the settings that are not preferences.
save_word() { # <fix> <name> <word>
    local dir="$STATE_DIR/$1/words"; mkdir -p "$dir"
    [ -e "$dir/$2" ] || echo "$3" > "$dir/$2"
}
saved_word() { cat "$STATE_DIR/$1/words/$2" 2>/dev/null; }
forget() { rm -rf "${STATE_DIR:?}/$1"; }
applied() { [ -e "$STATE_DIR/$1/applied" ]; }
mark_applied() { mkdir -p "$STATE_DIR/$1"; : > "$STATE_DIR/$1/applied"; }

# --- Fixes ---------------------------------------------------------------------------------------------------------
# Each fix_<id> takes apply|undo|check and returns 0 when done (check: when the setting is in place). A refused apply
# sets REFUSAL to the reason word and changes nothing.

# CIS 2.2.1, 2.2.2: the application firewall on, in stealth mode (no answer to probes such as ping). Apps that are
# signed keep receiving connections, as macOS allows by default; it never switches to "block all".
fw_on() { "$SOCKETFILTERFW" --getglobalstate 2>/dev/null | grep -qE 'State = [12]'; }
fw_stealth() { "$SOCKETFILTERFW" --getstealthmode 2>/dev/null | grep -qiE 'stealth mode (is )?(on|enabled)'; }
fix_mac_firewall() {
    case "$1" in
        check) fw_on && fw_stealth ;;
        apply)
            [ -x "$SOCKETFILTERFW" ] || refuse not-installed || return 1
            if pref_managed com.apple.security.firewall EnableFirewall || pref_managed com.apple.security.firewall EnableStealthMode; then refuse managed-by-profile; return 1; fi
            if ! fw_on; then save_word mac-firewall global off; "$SOCKETFILTERFW" --setglobalstate on >/dev/null 2>&1 || return 1; fi
            if ! fw_stealth; then save_word mac-firewall stealth off; "$SOCKETFILTERFW" --setstealthmode on >/dev/null 2>&1 || return 1; fi ;;
        undo)
            [ "$(saved_word mac-firewall stealth)" = "off" ] && "$SOCKETFILTERFW" --setstealthmode off >/dev/null 2>&1
            [ "$(saved_word mac-firewall global)" = "off" ] && "$SOCKETFILTERFW" --setglobalstate off >/dev/null 2>&1
            return 0 ;;
    esac
}

# CIS 2.6.5: Gatekeeper on (apps from the App Store and identified developers). Since macOS 15 turning it off needs a
# person in System Settings, so its undo can need one too; it then reports needs-person and keeps what it saved.
gk_on() { spctl --status 2>/dev/null | grep -q '^assessments enabled'; }
fix_mac_gatekeeper() {
    case "$1" in
        check) gk_on ;;
        apply) save_word mac-gatekeeper status disabled; spctl --master-enable >/dev/null 2>&1 || return 1 ;;
        undo)
            [ "$(saved_word mac-gatekeeper status)" = "disabled" ] || return 0
            spctl --master-disable >/dev/null 2>&1
            if gk_on; then refuse needs-person; return 1; fi ;;
    esac
}

# CIS 1.2-1.6: macOS checks for, downloads and installs its updates, security responses and App Store app updates.
# Only the values that fail change; a deferral or schedule set by a configuration profile is refused, not fought.
# Each entry: domain key rule (absent-ok: passing when not set, as macOS's default is on; required: must be 1).
UPDATE_PREFS="com.apple.SoftwareUpdate:AutomaticCheckEnabled:absent-ok com.apple.SoftwareUpdate:AutomaticDownload:absent-ok com.apple.SoftwareUpdate:AutomaticallyInstallMacOSUpdates:absent-ok com.apple.SoftwareUpdate:ConfigDataInstall:required com.apple.SoftwareUpdate:CriticalUpdateInstall:required com.apple.commerce:AutoUpdate:required"
update_pref_ok() { # <domain> <key> <rule>
    local v; v=$(pref_get "$1" "$2")
    [ "$v" = "1" ] || { [ "$3" = "absent-ok" ] && [ -z "$v" ]; }
}
fix_mac_auto_updates() {
    local e d k rule
    case "$1" in
        check) for e in $UPDATE_PREFS; do IFS=: read -r d k rule <<< "$e"; update_pref_ok "$d" "$k" "$rule" || return 1; done ;;
        apply)
            for e in $UPDATE_PREFS; do IFS=: read -r d k rule <<< "$e"; update_pref_ok "$d" "$k" "$rule" || ! pref_managed "$d" "$k" || refuse managed-by-profile || return 1; done
            for e in $UPDATE_PREFS; do
                IFS=: read -r d k rule <<< "$e"
                update_pref_ok "$d" "$k" "$rule" || set_pref mac-auto-updates "$d" "$k" -bool true || return 1
            done ;;
        undo) restore_prefs mac-auto-updates ;;
    esac
}

# CIS 2.12.1, 2.3.3.3 (guest access to shared folders): no guest login and no guest access to file sharing. The Guest
# user's home folder, if any, is left alone (it may hold files).
guest_status() { sysadminctl "$1" status 2>&1 | grep -qiE "$2 (access )?enabled"; }
guest_login_off() { [ "$(pref_get com.apple.MCX DisableGuestAccount)" = "1" ] || [ "$(pref_get com.apple.loginwindow GuestEnabled)" = "0" ]; }
fix_mac_guest_off() {
    case "$1" in
        check) guest_login_off && sysadminctl -smbGuestAccess status 2>&1 | grep -qi 'SMB guest access disabled' ;;
        apply)
            if ! guest_login_off; then
                if pref_managed com.apple.loginwindow GuestEnabled; then refuse managed-by-profile; return 1; fi
                guest_status -guestAccount 'Guest account' && { save_word mac-guest-off guest on; sysadminctl -guestAccount off >/dev/null 2>&1 || return 1; }
                # Read back what the CIS check reads; write it when sysadminctl left it unset.
                [ "$(pref_get com.apple.loginwindow GuestEnabled)" = "0" ] || set_pref mac-guest-off com.apple.loginwindow GuestEnabled -bool false || return 1
            fi
            if guest_status -smbGuestAccess 'SMB guest'; then save_word mac-guest-off smb on; sysadminctl -smbGuestAccess off >/dev/null 2>&1 || return 1; fi ;;
        undo)
            restore_prefs mac-guest-off
            [ "$(saved_word mac-guest-off guest)" = "on" ] && sysadminctl -guestAccount on >/dev/null 2>&1
            [ "$(saved_word mac-guest-off smb)" = "on" ] && sysadminctl -smbGuestAccess on >/dev/null 2>&1
            return 0 ;;
    esac
}

# CIS 2.10.3 (custom message for the login screen): a short warning under the login window. No OS details.
BANNER="Authorized users only. All activity may be monitored and reported."
fix_mac_login_message() {
    case "$1" in
        check) [ -n "$(pref_get com.apple.loginwindow LoginwindowText)" ] ;;
        apply) set_pref mac-login-message com.apple.loginwindow LoginwindowText -string "$BANNER" ;;
        undo) restore_prefs mac-login-message ;;
    esac
}

# CIS 2.6.6: FileVault. Report only: turning it on asks for a user's password and shows the recovery key, so a person
# at the Mac does it (System Settings, Privacy & Security, FileVault). NixGuard never starts or stops encryption.
fix_mac_filevault() {
    local s; s=$(fdesetup status 2>/dev/null)
    case "$1" in
        check) echo "$s" | grep -q 'FileVault is On' ;;
        apply)
            if echo "$s" | grep -qi 'Encryption in progress'; then refuse encrypting; else refuse needs-person; fi
            return 1 ;;
        undo) return 0 ;;
    esac
}

# --- Main ----------------------------------------------------------------------------------------------------------
read -r INPUT_JSON
[ -n "$INPUT_JSON" ] || { log_msg "Error: No input received from stdin."; exit 1; }
log_msg "Raw input received."
RAW_OP=$(json_arg "$INPUT_JSON" 0)
RAW_FIX=$(json_arg "$INPUT_JSON" 1)
RAW_RUN=$(json_arg "$INPUT_JSON" 2)
[[ "$RAW_RUN" =~ ^ngr-[a-f0-9]{16,32}$ ]] && RUN_ID="$RAW_RUN"
case "$RAW_OP" in apply|undo) OP="$RAW_OP" ;; *) log_msg "Error: refused operation."; finish failure invalid-operation ;; esac

FIXES="mac-firewall mac-gatekeeper mac-auto-updates mac-guest-off mac-login-message mac-filevault"
case " $FIXES " in *" $RAW_FIX "*) FIX="$RAW_FIX" ;; *) log_msg "Error: refused fix (not one NixGuard knows)."; finish failure unknown-fix ;; esac

[ "$(uname -s 2>/dev/null)" = "Darwin" ] || { log_msg "Error: $FIX is only for macOS."; finish failure unsupported-os; }

FN="fix_$(echo "$FIX" | tr '-' '_')"
if [ "$OP" = "apply" ]; then
    if ! applied "$FIX" && "$FN" check; then log_msg "$FIX is already in place; nothing was changed."; finish success already-compliant; fi
    log_msg "Applying $FIX."
    if ! "$FN" apply; then
        if [ -n "$REFUSAL" ]; then
            # Refusals come before any change; drop anything saved by this run only.
            applied "$FIX" || { restore_prefs "$FIX"; forget "$FIX"; }
            log_msg "Not applied: $REFUSAL. Nothing was changed."; finish failure "$REFUSAL"
        fi
        # A command failed half way: put back what this run changed (an earlier apply stays undoable).
        applied "$FIX" || { "$FN" undo; forget "$FIX"; }
        log_msg "Not applied: macOS did not accept the change; it was taken back."; finish failure change-failed
    fi
    mark_applied "$FIX"
    if "$FN" check; then log_msg "Applied $FIX and read it back."; finish success applied; fi
    log_msg "Applied $FIX, but the setting did not read back as expected."; finish failure not-in-effect
else
    if ! applied "$FIX" && [ ! -d "$STATE_DIR/$FIX" ]; then log_msg "Nothing to undo for $FIX."; finish success not-applied; fi
    log_msg "Undoing $FIX."
    if ! "$FN" undo; then
        log_msg "Undo of $FIX is waiting: ${REFUSAL:-a command failed}. What NixGuard saved is kept, so it can be tried again."
        finish failure "${REFUSAL:-change-failed}"
    fi
    forget "$FIX"
    log_msg "Undid $FIX: what NixGuard changed is back as it was."; finish success restored
fi
