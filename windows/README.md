# Sync-ZscalerCaBundles.ps1 (Windows)

Keeps the Zscaler root and intermediate certificates present in the CA bundles that developer tools use on Windows,
so TLS keeps working under Zscaler SSL inspection. Standalone; works in Windows PowerShell 5.1 and PowerShell 7+.
No admin rights needed for files and settings the user owns.

## Why This Exists

Behind Zscaler SSL inspection, tools such as Python (`certifi`, `requests`, `pip`), Conda, Git for Windows, Node/npm,
Java and custom applications often use standalone PEM/CRT bundles or truststores rather than the Windows Certificate
Store. If the Zscaler chain is missing from those, TLS fails with certificate verification errors.

## What changed in v2

The original script scanned broad folders and appended to any PEM file it found. v2 is safer and reversible:

* Only modifies files made entirely of CA certificates (no leaf certs, no private keys); skips `WindowsApps`, packaged
  apps and Windows system folders; writes atomically (no BOM).
* Default scope is known locations (env vars, `.npmrc`, `.curlrc`, git and pip config, Git for Windows, `certifi` in
  every Python/venv/conda/pipx/uv, Java). `-DeepScan` or `-SearchRoots` adds a recursive search.
  **Behavior change:** the old default search roots (`C:\ProgramData`, `C:\tools`, ...) are no longer scanned unless you ask.
* Skips bundles inside a git work tree or Docker build context (`-AllowProjectFiles` overrides).
* Compares by **SHA-256** (the old version used the SHA-1 thumbprint) and ignores expired certs. Optional fingerprint
  allowlist; without it the user certificate stores are not trusted as a source.
* Journals every change with a backup; `-Mode Restore` undoes it.
* New modes: `Build`, `Env`, `Restore`, `Export`, `Fingerprints`, `Schedule`, `Status`; Java truststores via `keytool`.

## Usage

```powershell
.\Sync-ZscalerCaBundles.ps1                      # Scan (default): report only
.\Sync-ZscalerCaBundles.ps1 -Mode Fix            # append missing certs (backup + journal first)
.\Sync-ZscalerCaBundles.ps1 -Mode Build -ApplyEnv  # combined bundle + user environment variables (only unset ones)
.\Sync-ZscalerCaBundles.ps1 -Mode Fingerprints -Write   # pin trusted fingerprints (review first)
.\Sync-ZscalerCaBundles.ps1 -Mode Restore -List  # then -Last -DryRun, -Last
.\Sync-ZscalerCaBundles.ps1 -Mode Export         # Zscaler certs only, for Docker
.\Sync-ZscalerCaBundles.ps1 -Mode Schedule -Install   # per-user task: at logon and daily
.\Sync-ZscalerCaBundles.ps1 -Mode Status
```

Useful switches: `-Quiet` (log only), `-NoJava`, `-DeepScan`, `-SearchRoots <paths>`, `-AllowProjectFiles`,
`-Allowlist <file>`, `-ZscalerSubjectPattern <regex>`, `-KeepDays <n>`, `-Force`, `-DryRun`.

`Build` makes one bundle = base bundle (Git for Windows / certifi, else the Windows Root store) + Zscaler certs + the CA
certs from every bundle the user already points tools at, so nothing they trusted is lost. `Env` sets User-scope
variables (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `PIP_CERT`, `NODE_EXTRA_CA_CERTS`, `GIT_SSL_CAINFO`,
`AWS_CA_BUNDLE`, `CARGO_HTTP_CAINFO`) **only when nobody has set them** and the tool's own config (`.curlrc`, git
`http.sslCAInfo`, `pip.ini`) does not decide. `-Mode Restore` removes them again.

Docker Desktop: run `-Mode Export`, then mount or `COPY` `zscaler-ca.pem` to `/usr/local/share/ca-certificates/zscaler.crt`
and run `update-ca-certificates` in the container. Containers are never modified.

## Default Paths

* Everything under `%LOCALAPPDATA%\ZscalerCaSync\`: `zscaler_ca_sync.log` (rotated at 1 MB), `status.env`,
  `journal.jsonl`, `Backups\<run-id>\` (30 days; the only backup of a still-changed file is kept),
  `zscaler-combined-ca.pem`, `zscaler-ca.pem`, `trusted_fingerprints.txt`.
* Fleet allowlist: `%ProgramData%\ZscalerCaSync\trusted_fingerprints.txt` (deploy with Intune/GPO).

## Exit codes

`0` ok · `1` other error · `2` `Build`/`Export`: no valid Zscaler cert · `3` missing prerequisite · `4` `Fix`: a fix failed
(a `[NO-WRITE]` file, for example under `Program Files` without admin rights, is not a failure).

## Status

Tested with PowerShell 7.4 on Linux: 45 automated checks (certificate sources replaced by `-TrustSource`; real `keytool`;
an unprivileged-user run for `[NO-WRITE]`). **Not tested:** Windows PowerShell 5.1, the real Windows certificate stores and
`Cert:` locations, writing User environment variables to the registry, `Register-ScheduledTask`, Git for Windows/Intune
layouts. The code avoids PowerShell 7-only syntax, but pilot on a few Windows machines first.
