#!/bin/bash
# Jamf Extension Attribute (String): ZscalerCaSync sync status
# Values: OK, STALE (OK but not refreshed in 3 days), NOT_RUN, NO_USER, NO_ZSCALER_CERT,
#         PREREQ_MISSING, ERROR, MISSING:<n>, ERRORS:<n>
KEY="sync"
U=$(/usr/bin/stat -f%Su /dev/console)
if [[ -z "$U" || "$U" == "root" || "$U" == "loginwindow" ]]; then
  echo "<result>NO_USER</result>"; exit 0
fi
S="/Users/$U/Library/Application Support/ZscalerCaSync/status.env"
[[ -f "$S" ]] || { echo "<result>NOT_RUN</result>"; exit 0; }
get() { /usr/bin/grep "^$1=" "$S" | /usr/bin/tail -1 | /usr/bin/cut -d= -f2-; }
R=$(get "${KEY}_result"); E=$(get "${KEY}_epoch")
[[ -n "$R" ]] || R="NOT_RUN"
NOW=$(/bin/date +%s)
if [[ "$R" == "OK" && "$E" =~ ^[0-9]+$ ]] && (( NOW - E > 259200 )); then R="STALE"; fi
echo "<result>$R</result>"
