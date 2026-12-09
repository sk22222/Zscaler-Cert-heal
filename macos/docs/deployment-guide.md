# ZscalerCaSync: Jamf Deployment and Usage Guide

*Audience: Jamf admins (Parts 1–6) and end users (Part 7). Script: `zscaler_ca_sync.zsh`.*

> **Status note:** the Python logic and the zsh script were tested in a Linux sandbox with stubbed macOS commands (see Part 11). Real macOS Keychain output, `launchctl`, Jamf policies, webhooks and email alerts have not been run on a real Mac. Run the pilot in Part 6 before any fleet-wide rollout.

## 1. What this does and why

When Zscaler inspects SSL, it re-signs traffic with its own root CA. macOS trusts that CA through the Keychain, but many tools ignore the Keychain and read their own CA file instead: Python (`certifi`), Homebrew's OpenSSL and curl, Node, pip, the AWS CLI, cargo and git. Those tools fail with errors such as `CERTIFICATE_VERIFY_FAILED` or `unable to get local issuer certificate`.

ZscalerCaSync reads the Zscaler certificates from the Keychain and:

1. **Builds a combined bundle** (`build`): macOS's system roots plus the Zscaler certs.
2. **Points tools at that bundle** (`env`): writes `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` and similar variables to `~/.zshenv`.
3. **Repairs custom CA bundles** (`sync --mode Fix`): finds CA files that don't contain the Zscaler certs and appends them, after taking a backup.

It never touches files inside `.app` bundles or system locations, files that contain private keys, or files that contain non-CA (leaf) certificates.

## 2. What gets installed and changed on a machine

| Item | Location | Owner / context |
| --- | --- | --- |
| Script | `/usr/local/share/ZscalerCaSync/zscaler_ca_sync.zsh` | root:wheel, 755 |
| LaunchAgent (scheduler) | `/Library/LaunchAgents/com.yourcompany.zscalercasync.plist` | root:wheel, 644; runs as the logged-in user |
| Combined bundle | `~/Library/Application Support/ZscalerCaSync/zscaler-combined-ca.pem` | user |
| Env block | `~/.zshenv` (between `ZscalerCaSync env` markers; previous copy saved as `.zshenv.zscalersync.bak`) | user |
| Backups of fixed files | `~/Library/Application Support/ZscalerCaSync/Backups/<run-id>/` (deleted after 30 days) | user |
| Log | `~/Library/Logs/ZscalerCaSync/zscaler_ca_sync.log` (rotated to `.log.1` once it passes 1 MB) | user |
| Status file (read by the Jamf extension attributes) | `~/Library/Application Support/ZscalerCaSync/status.env` | user |

**Important design point:** Jamf runs scripts as **root**, but this tool must act on the **logged-in user's** files and Keychain. Running it directly as root would modify `/var/root` instead of the user's home. So Jamf policies call a small wrapper that switches to the console user, and the scheduled job is a LaunchAgent, which already runs as the user.

## 3. Prerequisites

- **`zsh`, `openssl` and `security`.** All three ship with macOS (`openssl` is Apple's LibreSSL build), so there is nothing to install. What each is used for is in the table below.
- **A working `python3`.** On a Mac without Xcode Command Line Tools, `/usr/bin/python3` is a stub that pops up an install dialog. The script detects this, logs `[prereq] [ERROR]`, exits with code 3 and never runs the stub. Deploy Command Line Tools or a real Python first.
- **The Zscaler root certificate in the Keychain**, normally pushed by a Jamf configuration profile or the Zscaler client. If it is missing, `build` exits with code 2 and writes nothing.
- **Jamf Pro** with permission to create packages, scripts, policies and extension attributes (only needed for the Jamf deployment, not for running the script by hand).

**What each prerequisite is used for**

| Tool | Used for | Commands |
| --- | --- | --- |
| `security` | Exports the certificates from the macOS keychains (`security find-certificate -a -p`): the system roots, the System keychain and the user's login keychain. This is how the Zscaler certs are found. | `build`, `sync` |
| `openssl` | Reads each candidate certificate: its subject (to match `--pattern`) and expiry (expired certs are ignored), and, for small files, whether each cert is a CA (so leaf certificates are never edited). It makes no network connections and changes no files. | `build`, `sync` |
| `python3` | Runs the embedded helper that parses PEM files, computes fingerprints, de-duplicates, makes backups and writes files atomically. It uses the standard library only, so no pip packages are needed. `certifi` is used only as a fallback base bundle if `/etc/ssl/cert.pem` is missing. | all commands |
| `zsh` | The script itself. | all commands |
| `xcode-select` | Checks whether Command Line Tools are installed, so the `python3` stub is never run. | all commands |

Could `openssl` be dropped? Parsing certificate subjects, expiry and CA flags in pure Python would need either a lot more code or the third-party `cryptography` package. Because `openssl` is already on every Mac, using it avoids both.

## 4. Command reference

Run `zscaler_ca_sync.zsh <command> --help` for details.

| Command | Purpose | Key options |
| --- | --- | --- |
| `build` | Build or refresh the combined bundle | `--output`, `--pattern`, `--base`, `--apply-env`, `--quiet` |
| `sync` | Scan or fix individual CA bundles | `--mode Scan\|Fix`, `--pattern`, `--keep-days N`, `--quiet`, `--scan-protected-folders`, optional root dirs |
| `env` | Print or write the env-variable block | `--write`, `--bundle`, `--file`, `--launchctl` |
| `hook` | Print or write shell wrappers for brew/pip/pip3/uv | `--write`, `--file` |

**Exit codes**

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Other error (for example, no base bundle found, or `sync` found no Zscaler cert in the Keychain) |
| 2 | `build` only: no valid Zscaler certificate in the Keychain; existing bundle left untouched |
| 3 | Missing prerequisite (for example, Command Line Tools not installed) |
| 4 | `sync` only: at least one bundle could not be fixed because of an error (for example, the backup could not be written) |

**Defaults worth knowing**

- `sync` defaults to **Scan** (report only). Nothing is modified unless you pass `--mode Fix`.
- `sync` skips `~/Library`, `~/Desktop`, `~/Documents`, `~/Downloads`, `~/Movies`, `~/Music` and `~/Pictures`, so macOS doesn't show privacy prompts. Use `--scan-protected-folders` only if the caller has Full Disk Access, or pass specific project folders as positional arguments.
- A bundle the user has no permission to write (for example, a root-owned `certifi` file under `/usr/local`) is logged as `[NO-WRITE]` and left unchanged. It is not an error and does not fail the policy, but it keeps the sync status at `MISSING:<n>` so support can see it.
- The shell **hooks** (`hook --write`) are optional. In a managed fleet the scheduled job replaces them, so don't deploy them unless you want refreshes right after `brew`/`pip` installs.

## 5. Jamf setup

### 5.1 Package the files

Build a package (Composer or `pkgbuild`) that installs the script and the LaunchAgent:

```
/usr/local/share/ZscalerCaSync/zscaler_ca_sync.zsh      (root:wheel, 755)
/Library/LaunchAgents/com.yourcompany.zscalercasync.plist  (root:wheel, 644)
```

The script path must be stable: the optional hooks write that path into users' `.zshrc`.

**LaunchAgent plist** (runs at login and every 24 hours, as the user):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.yourcompany.zscalercasync</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/zsh</string>
    <string>-c</string>
    <string>S=/usr/local/share/ZscalerCaSync/zscaler_ca_sync.zsh; "$S" build --quiet; "$S" sync --mode Fix --quiet</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>StartInterval</key><integer>86400</integer>
  <key>ProcessType</key><string>Background</string>
  <key>LowPriorityIO</key><true/>
</dict>
</plist>
```

A LaunchAgent in `/Library/LaunchAgents` loads at the user's next login. To start it for the person who is logged in now, add a postinstall step (as root):

```bash
#!/bin/bash
USER_NAME=$(/usr/bin/stat -f%Su /dev/console)
if [[ -n "$USER_NAME" && "$USER_NAME" != "root" && "$USER_NAME" != "loginwindow" ]]; then
  USER_ID=$(/usr/bin/id -u "$USER_NAME")
  /bin/launchctl bootstrap "gui/$USER_ID" /Library/LaunchAgents/com.yourcompany.zscalercasync.plist 2>/dev/null || true
fi
exit 0
```

Replace `com.yourcompany` with your reverse-DNS prefix everywhere.

### 5.2 Wrapper script for Jamf policies and Self Service

Upload this as a Jamf script (Settings → Computer Management → Scripts). Jamf parameters: `$4` = mode (`scan` or `fix`, default `fix`), `$5` = `setup` to also write the env block, `$6` = `notify` to show the user a dialog, `$7` = optional HTTPS URL that receives a redacted run log when the run fails (see 5.6).

```bash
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
```

The wrapper returns a non-zero exit code when `build` fails or `sync` hits an error (exit 4), so Jamf shows the policy as failed. After each run it prints only that run's `WARN`, `ERROR` and `CHANGE` lines (at most 40, plus the summary line) into the policy log, so support can read the reason without remote access. The same script is provided as `jamf/zscaler_jamf_wrapper.sh`; use that file as is.

### 5.3 Policies

| Policy | Payload | Trigger / frequency | Scope |
| --- | --- | --- | --- |
| **ZscalerCaSync: Install** | The package from 5.1, then the wrapper with `$4=fix`, `$5=setup`. Enable **Maintenance → Update Inventory**. | Enrollment Complete and Recurring Check-in; Once per computer (or Ongoing with a smart group for outdated versions) | All managed Macs that sit behind Zscaler |
| **ZscalerCaSync: Fix my certificates** (Self Service) | The wrapper with `$4=fix`, `$6=notify`, optionally `$7=<log URL>`. Enable **Update Inventory**. | Self Service; Ongoing | Same as above |
| *(optional)* **ZscalerCaSync: Daily repair** | The wrapper with `$4=fix`, optionally `$7=<log URL>`. Enable **Update Inventory**. | Recurring Check-in; once per day | Same as above |

The LaunchAgent already provides the daily repair, so the third policy is only a backup. The `setup` parameter writes `~/.zshenv` once. The daily job then only refreshes the bundle, which the env variables already point at.

For the Self Service policy, set the display name and a description (see the user text in Part 7), and optionally an icon.

### 5.4 Extension Attributes: fleet health

Create two Script extension attributes (data type String) from `jamf/ea_build_status.sh` and `jamf/ea_sync_status.sh`. They read the status file the tool writes after every run, so they report the latest result of any run, including the daily LaunchAgent run. The build EA is shown below; the sync EA is the same script with `KEY="sync"`.

```bash
#!/bin/bash
# Jamf Extension Attribute (String): ZscalerCaSync build status
# Values: OK, STALE (OK but not refreshed in 3 days), NOT_RUN, NO_USER, NO_ZSCALER_CERT,
#         PREREQ_MISSING, ERROR
KEY="build"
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
```

**What the values mean**

| Value | EA | Meaning | What support does |
| --- | --- | --- | --- |
| `OK` | both | Last run succeeded and nothing is missing | Nothing |
| `STALE` | both | Last result was `OK` but is more than 3 days old: the agent isn't running, or nobody has logged in | Check the LaunchAgent (`launchctl print gui/<uid>/com.yourcompany.zscalercasync`); run the Self Service policy |
| `NOT_RUN` | both | No status file yet | Run the Install policy |
| `NO_USER` | both | Nobody was logged in at inventory time | Nothing; it reports again after the next login |
| `NO_ZSCALER_CERT` | both | No valid Zscaler cert in the Keychain (not installed, or expired) | Check the Zscaler certificate profile or client |
| `PREREQ_MISSING` | both | Command Line Tools or Python is missing | Deploy Command Line Tools |
| `ERROR` | build | Any other build failure (for example, no base bundle) | Read the log excerpt in the policy log |
| `MISSING:<n>` | sync | `<n>` bundles lack the cert and the user can't write them (`[NO-WRITE]`), or Scan mode found them | Fix once with admin rights, or accept the risk for that bundle |
| `ERRORS:<n>` | sync | `<n>` fixes failed (exit 4) | Read the ERROR lines in the policy log |

Build a **smart computer group** named *ZscalerCaSync: needs attention* with grouped criteria: (Build status *is not* `OK` AND Build status *is not* `NO_USER`) OR (Sync status *is not* `OK` AND Sync status *is not* `NO_USER`). The EAs update only when a Mac submits inventory, so enable **Update Inventory** in every ZscalerCaSync policy. Runs by the LaunchAgent show up at the Mac's next scheduled inventory.

### 5.5 Alerting support staff

Jamf can notify staff when a Mac joins the smart group. These settings were not verified against a live Jamf Pro instance, so confirm the menu names in yours.

- **Email:** turn on the smart group's email notification for membership changes. This needs an SMTP server configured in Jamf Pro.
- **Webhook:** add a webhook for the smart computer group membership change event, filtered to this group, and point it at your ticketing system. Jamf's payload is not in Slack or Teams format, so a chat integration usually needs a small adapter (an automation platform or serverless function).
- **Test it:** on a pilot Mac, remove the Zscaler cert from the Keychain, run the Self Service policy with Update Inventory enabled, and confirm the Mac enters the group and the notification arrives. Restore the cert and confirm the Mac leaves the group.

### 5.6 Central log upload (optional)

Set Jamf parameter `$7` in the wrapper to an HTTPS URL. When a run fails (non-zero exit), the wrapper POSTs a plain-text body: one header line (host, serial, exit code, mode, time) followed by up to 200 lines of that run's log.

- Only failures upload. `[NO-WRITE]` and `MISSING:<n>` runs exit 0 and don't upload.
- Redaction replaces `/Users/<name>` with `/Users/<user>`. File paths below the home folder and certificate subject names remain in the log, so get privacy review before enabling it.
- A failed upload prints a warning, times out after 20 seconds and never changes the policy result.
- Jamf script parameters are visible to Jamf admins. Use a write-only, single-purpose endpoint and don't put reusable credentials in the URL.

## 6. Pilot and rollout checklist

1. **Pick 5–10 pilot Macs**, including at least one developer Mac with Homebrew, a Python venv and Node, and one clean Mac with none of those.
2. **Run a Scan first.** On a pilot Mac, run `sudo -u <user> /usr/local/share/ZscalerCaSync/zscaler_ca_sync.zsh sync --mode Scan` and read the log. Check which files would be changed and whether any surprise paths appear.
3. **Deploy the Install policy** to the pilot group and confirm:
   - the log shows `build: Wrote ...` and the Zscaler cert fingerprints;
   - `~/.zshenv` has the `ZscalerCaSync env` block;
   - in a **new terminal**, `echo $SSL_CERT_FILE` prints the bundle path;
   - `curl -sS https://pypi.org -o /dev/null -w '%{http_code}\n'` returns `200` on a machine under inspection;
   - after inventory, both status EAs show `OK`.
4. **Test the Self Service button** as a standard user. The dialog should appear, and the policy log should show only that run's `WARN`, `ERROR` and `CHANGE` lines.
5. **Test failure reporting.** On a test Mac, remove the Zscaler cert from the Keychain and run the Self Service policy with Update Inventory enabled. Confirm that:
   - the policy shows as failed, with the `ERROR` line in its log;
   - both EAs show `NO_ZSCALER_CERT`;
   - the Mac enters the smart group and the alert arrives (5.5);
   - if `$7` is set, the upload arrives and shows `/Users/<user>`, not the real account name;
   - the existing bundle was not overwritten. Then restore the cert.
6. **Test the unwritable case.** Leave a root-owned CA file without the cert on a test Mac. The policy should succeed, the log should show `[NO-WRITE]`, and the sync EA should show `MISSING:1`.
7. **Watch the pilot for a week**, covering a `brew upgrade` and a `pip install --upgrade certifi`. Both overwrite CA files, and the next scheduled run (or the Self Service button) should repair them.
8. **Expand in waves**, checking the smart group between waves.

## 7. End-user guide (Self Service text)

**What is this?** Our network inspects secure (HTTPS) traffic. Some developer tools, such as Python, Homebrew, Node and pip, don't know about our inspection certificate and show errors like *"certificate verify failed"*. This tool teaches them to trust it.

**When should I use it?** If a command-line tool or script suddenly fails with a certificate error, especially after updating Homebrew, Python or Node, click **Fix my certificates** in Self Service.

**What happens when I click it?**

- It checks your certificate files and adds our company certificate where it's missing.
- It makes a backup of every file before changing it.
- It changes a few lines in your `~/.zshenv`.
- It doesn't touch your applications, passwords or personal files.
- It takes under a minute, and a dialog tells you when it's done.

**After it finishes,** open a **new** Terminal window, because already-open terminals don't pick up the change. Quit and reopen apps launched from the Dock if they still show errors.

**Still broken?** Contact IT and mention the log file at `~/Library/Logs/ZscalerCaSync/zscaler_ca_sync.log`.

## 8. Troubleshooting

| Symptom | Likely cause | What to do |
| --- | --- | --- |
| EA `NO_ZSCALER_CERT` (exit 2) | Zscaler root cert isn't in the Keychain yet, or has expired | Check the Zscaler client or certificate profile. On the Mac: `security find-certificate -a -c Zscaler`. |
| EA `PREREQ_MISSING` (exit 3) | No Command Line Tools or Python | Deploy Command Line Tools, then re-run the policy. |
| Sync EA `MISSING:<n>` | Bundles lacking the cert that the user can't write (`[NO-WRITE]` in the log), such as root-owned files under `/usr/local` | Fix them with admin rights outside this tool (replace the file or change its ownership), or accept the risk for those bundles. |
| Sync EA `ERRORS:<n>` (exit 4) | A fix failed, for example the backup couldn't be written (disk full, folder permissions) | Read the `ERROR` lines in the policy log. The affected file is left unchanged. |
| EA `STALE` | No run in 3+ days: the LaunchAgent isn't loaded, or the user hasn't logged in | `launchctl print gui/<uid>/com.yourcompany.zscalercasync`; run the Self Service policy. |
| Tool still fails after a successful run | Terminal opened before `.zshenv` changed, or the tool uses its own bundle | Open a new terminal. Run `env \| grep -i -E 'SSL_CERT\|CA_BUNDLE'`. Run a Scan and look for the tool's CA file in the log. |
| GUI apps (VS Code from the Dock, for example) still fail | They don't read `.zshenv` | Run `env --write --launchctl` as the user, then restart the app. |
| A custom bundle was not fixed | Skip rules: inside a `.app` or system location, contains a private key or non-CA certs, over 5 MB, or in a protected user folder | Look for `[SKIP]` lines in the log; each states the reason. |
| Fixed bundle reverted | `brew upgrade` or `pip install -U certifi` overwrote it | The next scheduled run repairs it, or the user clicks the Self Service button. |
| Privacy prompt appears ("zsh would like to access Documents") | `--scan-protected-folders` was used or a root dir inside a protected folder was passed | Remove that option or folder from the policy. |
| `log upload failed` in the policy log | The `$7` URL is unreachable or rejected the POST | Check the endpoint. The policy result is unaffected. |
| Log is empty or no status file | The agent hasn't run yet, or `launchctl bootstrap` failed | Run `launchctl print gui/<uid>/com.yourcompany.zscalercasync` as the user; or log out and back in. |

**Reading the log:** lines are `[timestamp] [run-id] [LEVEL] message`. Levels: `INFO`, `WARN` (a bundle is missing the cert or can't be written), `CHANGE` (a file was fixed), `ERROR`. The latest result of each command is also in `status.env` as `build_result`, `sync_result`, `sync_missing`, `sync_errors` and timestamps.

## 9. Rollback and uninstall

Per user:

1. Stop the agent: `launchctl bootout gui/$(id -u)/com.yourcompany.zscalercasync`.
2. Remove the env block from `~/.zshenv` (everything between the `ZscalerCaSync env` markers), or restore `~/.zshenv.zscalersync.bak`.
3. Restore a fixed file from `~/Library/Application Support/ZscalerCaSync/Backups/<run-id>/`. Backup file names are the original full path with `/` replaced by `_`.
4. Delete `~/Library/Application Support/ZscalerCaSync/` and `~/Library/Logs/ZscalerCaSync/`.

Fleet-wide: remove the policies from scope, then deploy a package or script that deletes `/usr/local/share/ZscalerCaSync/` and `/Library/LaunchAgents/com.yourcompany.zscalercasync.plist`.

## 10. Security notes and known limits

- **What gets trusted.** The script treats any non-expired certificate whose subject matches `--pattern` (default `Zscaler`) in the system **or the user's login keychain** as a Zscaler cert. A user can add certificates to their own login keychain. Consider tightening the pattern (for example, `"Zscaler Root CA"`) and, if your policy requires it, adding a fingerprint allowlist.
- **Apps with their own certs.** Files inside signed `.app` bundles are deliberately left alone, so Electron and other self-contained apps that ship their own CA list need vendor-specific configuration.
- **Homebrew.** `brew upgrade ca-certificates` and similar commands overwrite patched files. The daily job and the Self Service button are what keep it repaired.
- **Native Keychain trust** (pip `truststore`, `UV_NATIVE_TLS=1`, Node `NODE_USE_SYSTEM_CA=1`) is not configured by this tool. Evaluate it separately in a pilot.
- **Fixes are file edits.** Always keep the backup retention (`--keep-days`, default 30) long enough for your support cycle.
- **Logs and uploads.** The log, the policy-log excerpt and the optional upload contain file paths and certificate subject names. Redaction only replaces the user's home folder name. Review with privacy or legal before enabling `$7`, and use a write-only endpoint.
- **Status file.** `status.env` holds only result codes, counts, timestamps and run IDs, not paths.

## 11. What was tested

The checks ran in a Linux sandbox with zsh 5.9, real `openssl` and Python, a stub `security` command serving a fake Keychain, and a real unprivileged user with a `/Users/<name>` home. The Jamf wrapper ran with only its macOS-specific lines substituted (`stat` for the console user, `launchctl asuser`, `osascript`). All 43 checks passed on three consecutive runs.

| Area | What was checked |
| --- | --- |
| Fixing bundles | A small custom CA bundle gets the cert plus a backup. A leaf `cert.pem` and a file inside a `.app` stay untouched. A re-run changes nothing and makes no new backup. |
| Policy log output (change 1) | Only the run's `WARN`, `ERROR`, `CHANGE` and summary lines appear, none of the `INFO` noise, and it still works when the log rotates mid-run. |
| Status EAs (change 2) | Values `OK`, `MISSING:2`, `ERRORS:1`, `NO_ZSCALER_CERT`, `PREREQ_MISSING`, `STALE`, `NOT_RUN` and `NO_USER` all come out as designed. |
| Failure handling | Missing Zscaler cert: exit 2, old bundle intact. Fix error: exit 4, file unchanged. Command Line Tools missing: exit 3, Python stub never run. Unwritable files: warning, exit 0. |
| Upload (change 4) | A failed run posts a header plus only that run's log, with `/Users/<name>` redacted. Nothing uploads on success. An unreachable URL warns without changing the exit code. |
| Log rotation | A log over 1 MB rotates to `.log.1`. |

**Not tested** (needs a real Mac or Jamf):

- Real macOS `security` output and Keychain trust settings.
- `launchctl asuser`, the LaunchAgent and the package postinstall.
- Jamf policies, Self Service, Update Inventory and extension attribute collection.
- Smart group email and webhook alerts (change 3).
- Homebrew, pyenv and conda layouts beyond file-name matching.
