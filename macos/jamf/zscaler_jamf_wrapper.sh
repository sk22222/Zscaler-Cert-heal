#!/bin/bash
# ZscalerCaSync Jamf wrapper. Jamf runs scripts as root; this runs the tool as the logged-in user,
# prints this run's WARN/ERROR/CHANGE log lines into the Jamf policy log, and (optionally) uploads
# a redacted copy of the run log when something fails.
#
# Jamf parameters:
#   $4  mode: scan | fix            (default: fix)
#   $5  "setup" to also write the env block to ~/.zshenv (first run / install policy)
#   $6  "notify" to show the user a dialog when finished (Self Service)
#   $7  optional https URL that receives a redacted run log (plain-text POST) on failure
SCRIPT="/usr/local/share/ZscalerCaSync/zscaler_ca_sync.zsh"
MODE=$(echo "${4:-fix}" | tr '[:upper:]' '[:lower:]')
[[ "$MODE" == "scan" || "$MODE" == "fix" ]] || MODE="fix"
UPLOAD_URL="$7"

USER_NAME=$(/usr/bin/stat -f%Su /dev/console)
if [[ -z "$USER_NAME" || "$USER_NAME" == "root" || "$USER_NAME" == "loginwindow" ]]; then
  echo "No user is logged in; nothing to do."
  exit 0
fi
USER_ID=$(/usr/bin/id -u "$USER_NAME")
[[ -x "$SCRIPT" ]] || { echo "ERROR: ZscalerCaSync is not installed at $SCRIPT"; exit 1; }

LOG="/Users/$USER_NAME/Library/Logs/ZscalerCaSync/zscaler_ca_sync.log"
run_as_user() { /bin/launchctl asuser "$USER_ID" /usr/bin/sudo -u "$USER_NAME" -H "$@"; }

# Remember where the log ends so we can show only THIS run's lines afterwards.
START=0; [[ -f "$LOG" ]] && START=$(/usr/bin/wc -c < "$LOG" | /usr/bin/tr -d ' ')

rc=0
if [[ "$5" == "setup" ]]; then
  run_as_user "$SCRIPT" build --apply-env --quiet || rc=$?
else
  run_as_user "$SCRIPT" build --quiet || rc=$?
fi
run_as_user "$SCRIPT" sync --mode "$MODE" --quiet || { s=$?; [[ $rc -eq 0 ]] && rc=$s; }

# This run's log lines (if the log rotated mid-run, read it from the top).
END=0; [[ -f "$LOG" ]] && END=$(/usr/bin/wc -c < "$LOG" | /usr/bin/tr -d ' ')
(( END < START )) && START=0
RUN_LOG=$(/usr/bin/tail -c +$((START + 1)) "$LOG" 2>/dev/null)

echo "---- ZscalerCaSync log (this run, WARN/ERROR/CHANGE only) ----"
printf '%s\n' "$RUN_LOG" | /usr/bin/grep -E '\] \[(WARN|ERROR|CHANGE)\] |Summary ->' | /usr/bin/head -40
echo "---- end of log excerpt ----"

if [[ $rc -ne 0 && -n "$UPLOAD_URL" ]]; then
  SERIAL=$(/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null | /usr/bin/awk -F'"' '/IOPlatformSerialNumber/{print $4}')
  {
    echo "host=$(/bin/hostname) serial=${SERIAL:-unknown} user=<user> exit=$rc mode=$MODE time=$(/bin/date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf '%s\n' "$RUN_LOG" | /usr/bin/sed "s#/Users/$USER_NAME#/Users/<user>#g" | /usr/bin/tail -200
  } | /usr/bin/curl -fsS --max-time 20 -X POST -H 'Content-Type: text/plain' --data-binary @- "$UPLOAD_URL" >/dev/null \
    && echo "Uploaded redacted run log." || echo "WARN: log upload failed (policy result unaffected)."
fi

if [[ "$6" == "notify" ]]; then
  if [[ $rc -eq 0 ]]; then MSG="Your certificates were checked and updated."
  else MSG="Something went wrong (code $rc). Please contact IT."; fi
  run_as_user /usr/bin/osascript -e "display dialog \"$MSG\" buttons {\"OK\"} default button 1 with title \"Certificate Fix\" giving up after 60" >/dev/null 2>&1
fi

echo "ZscalerCaSync finished for $USER_NAME (exit $rc)"
exit $rc
