#!/bin/bash
# Checks for linux/active-response/nixguard-drill.sh. The script runs with a PATH that holds fake ssh, useradd and
# userdel (they record their calls), a fake root (NIXGUARD_DRILL_ROOT) and no waits, so nothing on this machine changes.
# Run: bash tests/linux-drill.test.sh   (needs bash and jq)
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SCRIPT="$ROOT/linux/active-response/nixguard-drill.sh"
FAILS=0; PASSES=0
command -v jq >/dev/null 2>&1 || { echo "missing jq"; exit 2; }
bash -n "$SCRIPT" || { echo "FAIL: syntax"; exit 1; }

WORK=$(mktemp -d); trap 'rm -rf "$WORK"; [ -n "${LISTENER:-}" ] && kill "$LISTENER" 2>/dev/null' EXIT
FAKE_BIN="$WORK/bin"; mkdir -p "$FAKE_BIN"
for tool in ssh useradd userdel; do
  cat > "$FAKE_BIN/$tool" <<EOF
#!/bin/bash
echo "$tool \$*" >> "\$FAKE_STATE/calls"
[ -e "\$FAKE_STATE/$tool.fail" ] && exit 1
exit 0
EOF
  chmod +x "$FAKE_BIN/$tool"
done

RUN="ngr-0123456789abcdef0123"
MARK="ngdrill-01234567"
setup() {
  export FAKE_STATE="$WORK/state.$1"; rm -rf "$FAKE_STATE" "$WORK/root"; mkdir -p "$FAKE_STATE" "$WORK/root/etc/cron.d" "$WORK/root/tmp"
  : > "$FAKE_STATE/calls"; : > "$WORK/ar.log"; echo "root:x:0:0::/root:/bin/bash" > "$WORK/root/etc/passwd"
}
run_drill() { # <op> <drill> <run> [ssh port]
  echo "{\"parameters\":{\"extra_args\":[\"$1\",\"$2\",\"$3\"]}}" | env PATH="$FAKE_BIN:$PATH" NIXGUARD_AR_LOG="$WORK/ar.log" \
    NIXGUARD_DRILL_ROOT="$WORK/root" NIXGUARD_DRILL_KEEP=0 NIXGUARD_DRILL_USER_WAIT=0 NIXGUARD_DRILL_SSH_PORT="${4:-1}" \
    bash "$SCRIPT"
}
result() { grep -o '{"version".*' "$WORK/ar.log" | tail -1 | jq -r ".nixguard.$1"; }
check() { # <name> <condition...>
  if "${@:2}"; then PASSES=$((PASSES + 1)); else echo "FAIL: $1"; FAILS=$((FAILS + 1)); fi
}

# new-user: a locked system account with the marker as its name, then deleted.
setup user; run_drill run new-user "$RUN"
check "new-user ran" [ "$(result result)/$(result reason)/$(result marker)" = "success/ran/$MARK" ]
check "useradd made a locked system account without home" grep -q "^useradd -r -M -N -s .* -c NixGuard attack drill $MARK$" "$FAKE_STATE/calls"
check "the account was deleted" grep -q "^userdel $MARK$" "$FAKE_STATE/calls"
touch "$FAKE_STATE/userdel.fail"; run_drill run new-user "$RUN"
check "a failed delete is reported" [ "$(result result)/$(result reason)" = "failure/userdel-failed" ]

# cron-persist and eicar: the files hold what they should and are removed (KEEP 0 removes at once).
setup cron; run_drill run cron-persist "$RUN"
check "cron-persist ran" [ "$(result result)" = "success" ]
check "cron file removed" [ ! -e "$WORK/root/etc/cron.d/$MARK" ]
grep -q "Wrote $WORK/root/etc/cron.d/$MARK (comment only)" "$WORK/ar.log"; check "cron drill logged its file" [ $? -eq 0 ]
setup eicar; run_drill run eicar "$RUN"
check "eicar ran" [ "$(result result)/$(result target)" = "success/eicar" ]
check "eicar file removed" [ ! -e "$WORK/root/tmp/$MARK.com" ]
# The EICAR string must not appear whole in the script, or antivirus would flag the script itself.
check "the script does not contain the whole EICAR string" bash -c "! grep -q 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE' '$SCRIPT'"

# Leftovers from an interrupted drill are removed: an old marker file and a marker account.
setup leftover
touch -d '-1 hour' "$WORK/root/etc/cron.d/ngdrill-deadbeef"; echo "ngdrill-deadbeef:x:998:998::/:/usr/sbin/nologin" >> "$WORK/root/etc/passwd"
touch "$WORK/root/etc/cron.d/other-job"
run_drill run cron-persist "$RUN"
check "old marker file removed" [ ! -e "$WORK/root/etc/cron.d/ngdrill-deadbeef" ]
check "other cron files kept" [ -e "$WORK/root/etc/cron.d/other-job" ]
check "leftover account removed" grep -q "^userdel ngdrill-deadbeef$" "$FAKE_STATE/calls"

# ssh-bruteforce: refused without a local sshd; with one, 8 attempts as the marker user to 127.0.0.1.
setup ssh; run_drill run ssh-bruteforce "$RUN" 1
check "no ssh server is reported" [ "$(result result)/$(result reason)" = "failure/no-ssh-server" ]
check "no ssh attempt without a server" [ ! -s "$FAKE_STATE/calls" ]
if command -v python3 >/dev/null 2>&1; then
  PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
  python3 -c "import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1',$PORT)); s.listen(20); time.sleep(20)" &
  LISTENER=$!; sleep 0.5
  run_drill run ssh-bruteforce "$RUN" "$PORT"
  check "ssh-bruteforce ran" [ "$(result result)" = "success" ]
  check "8 attempts as the marker user, batch mode, no key" [ "$(grep -c "^ssh -n -p $PORT -o BatchMode=yes .* -o PubkeyAuthentication=no .* $MARK@127.0.0.1 true$" "$FAKE_STATE/calls")" = 8 ]
fi

# Refusals: unknown drill, operation and malformed run ids never reach a shell or a tool.
setup refuse
run_drill run 'eicar;id' "$RUN"; check "unknown drill refused" [ "$(result reason)" = "invalid-drill" ]
run_drill undo eicar "$RUN"; check "unknown operation refused" [ "$(result reason)" = "invalid-operation" ]
run_drill run eicar 'ngr-$(id)'; check "bad run id refused" [ "$(result reason)" = "invalid-run" ]
check "nothing ran on refusals" [ ! -s "$FAKE_STATE/calls" ]

echo "$PASSES passed, $FAILS failed"
[ "$FAILS" -eq 0 ]
