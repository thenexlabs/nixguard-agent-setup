#!/bin/bash
# Wazuh Active Response script: runs one harmless attack drill on Linux, so NixGuard can check whether the activity
# was detected. NixGuard runs it as "!nixguard-drill.sh" with extra_args [run, <drill id>, <run id>].
#
# Each drill copies what a real attacker does, without the harmful part, and leaves a unique marker,
# "ngdrill-<8 hex of the run id>", in what the system logs. NixGuard then looks for an alert from this endpoint that
# contains the marker. Found means detected, and nothing found means missed.
#
#   ssh-bruteforce  MITRE T1110.001  8 SSH sign-ins to 127.0.0.1 as a user that does not exist, with no password
#                                     sent (BatchMode). sshd logs "Invalid user ngdrill-...". Needs a local sshd.
#   new-user        MITRE T1136.001  creates a locked system account ngdrill-... with no home and no shell, and
#                                     deletes it 5 seconds later.
#   cron-persist    MITRE T1053.003  writes /etc/cron.d/ngdrill-... holding only a comment (no job), removed after 15
#                                     minutes.
#   eicar           MITRE T1105      writes the EICAR antivirus test file (a harmless standard test string, not
#                                     malware) to /tmp/ngdrill-....com, removed after 15 minutes.
#
# Safety: the drill id is one of these four words, and the marker comes from the validated run id, so nothing from the
# request reaches a shell. Nothing is downloaded, no password is tried or set, no network connection leaves the host,
# and every change is removed. Leftovers from an interrupted earlier drill are removed at the start of every run.
# One result line goes to active-responses.log (action "drill", result success when the drill ran), which manager
# rules 100920 and 100921 (nixguard_ar_rules.xml) store.
#
# Tests: tests/linux-drill.test.sh (NIXGUARD_DRILL_ROOT, fake ssh, useradd and userdel).

LOG_FILE="${NIXGUARD_AR_LOG:-/var/ossec/logs/active-responses.log}"
R="${NIXGUARD_DRILL_ROOT:-}"
# How long the cron and EICAR files stay, and how long the user account lives (tests set 0).
KEEP_S="${NIXGUARD_DRILL_KEEP:-900}"
USER_S="${NIXGUARD_DRILL_USER_WAIT:-5}"
SSH_PORT="${NIXGUARD_DRILL_SSH_PORT:-22}"

DRILL=""; RUN_ID=""; MARK=""

log_msg() { echo "$(date '+%Y/%m/%d %H:%M:%S') nixguard-drill: $1" >> "$LOG_FILE"; }
emit_result() { # <success|failure> <reason>
    echo "$(date '+%Y/%m/%d %H:%M:%S') active-response/bin/nixguard-drill: {\"version\":1,\"command\":\"add\",\"parameters\":{\"program\":\"nixguard-drill\"},\"nixguard\":{\"action\":\"drill\",\"target\":\"$DRILL\",\"run\":\"$RUN_ID\",\"result\":\"$1\",\"reason\":\"$2\",\"marker\":\"$MARK\"}}" >> "$LOG_FILE"
}
finish() { emit_result "$1" "$2"; [ "$1" = "success" ] && exit 0 || exit 1; }

# Removes a file later, detached from this script (Wazuh may stop the script when it returns).
remove_later() { # <path>
    if [ "$KEEP_S" -eq 0 ]; then rm -f "$1"; return; fi
    nohup sh -c "sleep $KEEP_S; rm -f '$1'" >/dev/null 2>&1 &
}

# Leftovers from a drill that was interrupted: older marker files, and marker accounts.
clean_leftovers() {
    find "$R/etc/cron.d" "$R/tmp" -maxdepth 1 -name 'ngdrill-*' -mmin +16 -delete 2>/dev/null
    local name
    for name in $(awk -F: '/^ngdrill-[a-f0-9]{8}:/ {print $1}' "$R/etc/passwd" 2>/dev/null); do
        userdel "$name" >/dev/null 2>&1 && log_msg "Removed leftover drill account $name."
    done
}

ssh_listening() {
    (exec 3<>"/dev/tcp/127.0.0.1/$SSH_PORT") 2>/dev/null
}

drill_ssh_bruteforce() {
    command -v ssh >/dev/null 2>&1 || finish failure no-ssh-client
    ssh_listening || finish failure no-ssh-server
    local i
    for i in 1 2 3 4 5 6 7 8; do
        ssh -n -p "$SSH_PORT" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o ConnectTimeout=5 -o PubkeyAuthentication=no -o LogLevel=QUIET "$MARK@127.0.0.1" true >/dev/null 2>&1
    done
    log_msg "Made 8 SSH sign-in attempts to 127.0.0.1 as the unknown user $MARK."
    finish success ran
}

drill_new_user() {
    command -v useradd >/dev/null 2>&1 || finish failure no-useradd
    local shell=/usr/sbin/nologin; [ -x "$R$shell" ] || shell=/sbin/nologin; [ -x "$R$shell" ] || shell=/bin/false
    # -r system account, -M no home, -N no group of its own; no password is set, so the account is locked.
    if ! useradd -r -M -N -s "$shell" -c "NixGuard attack drill" "$MARK" >/dev/null 2>&1; then finish failure useradd-failed; fi
    sleep "$USER_S"
    if ! userdel "$MARK" >/dev/null 2>&1; then log_msg "Could not delete $MARK; the next drill removes it."; finish failure userdel-failed; fi
    log_msg "Created and deleted the locked account $MARK."
    finish success ran
}

drill_cron_persist() {
    local file="$R/etc/cron.d/$MARK"
    [ -d "$R/etc/cron.d" ] || finish failure no-cron-d
    printf '# NixGuard attack drill %s: harmless, holds no job, removed automatically.\n' "$RUN_ID" > "$file" || finish failure write-failed
    chmod 644 "$file"
    remove_later "$file"
    log_msg "Wrote $file (comment only)."
    finish success ran
}

drill_eicar() {
    local file="$R/tmp/$MARK.com"
    # The EICAR test string, split so this script itself is not flagged by antivirus.
    printf '%s%s\n' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-' 'ANTIVIRUS-TEST-FILE!$H+H*' > "$file" || finish failure write-failed
    chmod 600 "$file"
    remove_later "$file"
    log_msg "Wrote the EICAR test file $file."
    finish success ran
}

# --- Main ----------------------------------------------------------------------------------------------------------
read -r INPUT_JSON
[ -n "$INPUT_JSON" ] || { log_msg "Error: No input received from stdin."; exit 1; }
command -v jq >/dev/null 2>&1 || { log_msg "Error: jq is missing."; exit 1; }
RAW_OP=$(echo "$INPUT_JSON" | jq -r '.parameters.extra_args[0] // empty')
RAW_DRILL=$(echo "$INPUT_JSON" | jq -r '.parameters.extra_args[1] // empty')
RAW_RUN=$(echo "$INPUT_JSON" | jq -r '.parameters.extra_args[2] // empty')
[[ "$RAW_RUN" =~ ^ngr-[a-f0-9]{16,32}$ ]] || { log_msg "Error: refused run id."; finish failure invalid-run; }
RUN_ID="$RAW_RUN"
MARK="ngdrill-${RUN_ID:4:8}"
[ "$RAW_OP" = "run" ] || { log_msg "Error: refused operation."; finish failure invalid-operation; }
case "$RAW_DRILL" in ssh-bruteforce|new-user|cron-persist|eicar) DRILL="$RAW_DRILL" ;; *) log_msg "Error: refused drill."; finish failure invalid-drill ;; esac

clean_leftovers
log_msg "Starting drill $DRILL ($RUN_ID, marker $MARK)."
case "$DRILL" in
    ssh-bruteforce) drill_ssh_bruteforce ;;
    new-user) drill_new_user ;;
    cron-persist) drill_cron_persist ;;
    eicar) drill_eicar ;;
esac
