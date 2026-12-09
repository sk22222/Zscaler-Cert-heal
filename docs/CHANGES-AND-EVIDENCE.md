# Changes, reasons and test evidence

This document records what was changed in the Zscaler CA tools (macOS, Linux, Windows), **why**, the test that shows it,
what the scripts **cannot** fix, and how to deal with those cases. Every result below is produced by a script in
[`tests/`](../tests/README.md) and the raw output is saved in [`tests/results/`](../tests/results/).

**Read this first: what the evidence is and is not.** All tests ran in a Linux sandbox with throw-away test certificates.
macOS was tested with a stubbed `security` command, Windows with PowerShell 7 on Linux (certificate sources replaced by
`-TrustSource`). Nothing here was run on a real Mac, a real Windows machine, Windows PowerShell 5.1, Jamf, Docker or a
real Zscaler Client Connector. A pilot on real machines is still required. See section 6.

## 1. Summary

The original tools solved a real problem (developer tools that use their own CA bundle fail under Zscaler inspection
when the Zscaler certificates are missing from that bundle; test 1 below reproduces it). But they were unsafe to run
silently on user machines:

* the original macOS `sync` could not run at all (zsh error, Windows line endings),
* in Fix mode they modified files they should never touch (signed `.app` bundles, files containing private keys, a
  developer's git repo, Docker build contexts),
* the macOS `env` step pointed every tool at a Zscaler-only bundle, which **breaks access to internal sites** that the
  developer's own bundle trusted (test 3 below),
* nothing could be undone, and failures were invisible to support.

v2 keeps the useful part and makes it safe, reversible and observable, and adds Java truststores, Docker export, a
fingerprint allowlist and a Linux tool.

## 2. Evidence 1 - original tools vs v2 on the same files

Script: `tests/experiments/legacy_vs_v2.sh`. The same set of files is given to the original and to v2; "YES" means the
tool changed the file. Correct behaviour: change the ordinary bundle and the venv `certifi` copy, leave the rest alone.

## macOS original (zscaler_ca_sync_original.zsh sync --mode Fix)

As shipped (after stripping the CRLF line endings):
```
cmd_sync:trap:41: undefined signal: RETURN
exit code: 1
```

With ONLY the failing line (`trap ... RETURN`, which zsh does not support) deleted, to see what the rest of the original would do:

| Fixture | File | Modified by original? |
|---|---|---|
| ordinary CA bundle (public + internal CA) | `plain/ca-bundle.pem` | YES |
| venv certifi inside a repo (should be fixed) | `repo/.venv/lib/python3.12/site-packages/certifi/cacert.pem` | YES |
| bundle inside a signed .app | `Foo.app/Contents/Resources/cacert.pem` | YES |
| file with a CA + a leaf (server) cert | `leafy/ca-bundle.crt` | YES |
| file that also holds a private key | `keyed/cacert.pem` | YES |
| bundle inside a developer's git repo | `repo/data/cacert.pem` | YES |
| bundle in a Docker build context | `dock/cacert.pem` | YES |

## macOS v2 (zscaler_ca_sync.zsh sync --mode Fix --deep-scan <home>)

(run with --deep-scan on the same folder so v2 sees the same files the original swept; v2's default scope looks at fewer places)

| Fixture | File | Modified by v2? |
|---|---|---|
| ordinary CA bundle (public + internal CA) | `plain/ca-bundle.pem` | YES |
| venv certifi inside a repo (should be fixed) | `repo/.venv/lib/python3.12/site-packages/certifi/cacert.pem` | YES |
| bundle inside a signed .app | `Foo.app/Contents/Resources/cacert.pem` | no |
| file with a CA + a leaf (server) cert | `leafy/ca-bundle.crt` | no |
| file that also holds a private key | `keyed/cacert.pem` | no |
| bundle inside a developer's git repo | `repo/data/cacert.pem` | no |
| bundle in a Docker build context | `dock/cacert.pem` | no |

## Windows original (Sync-ZscalerCaBundles_original.ps1 -Mode Fix -SearchRoots <home>; Cert: store read replaced by a shim; two CA variables set so it gets past the start-up crash, see above)

Original run with NO CA environment variables set (the normal state of a fresh machine), last output line (it crashes on .Count under Set-StrictMode; reproduced on PowerShell 7.4; it also crashes with exactly ONE variable set):
```
[2026-12-09 02:44:22] [20261209_024422] [INFO]   - [3D426E6CBE86DCDAEC33ABD372215D94654DE1EC] CN=Zscaler Intermediate Root CA (from shim)
[31;1mlegacy_shim.ps1: [31;1mThe property 'Count' cannot be found on this object. Verify that the property exists.[0m
```

| Fixture | File | Modified by original? |
|---|---|---|
| ordinary CA bundle (public + internal CA) | `plain/ca-bundle.pem` | YES |
| venv certifi inside a repo (should be fixed) | `repo/.venv/lib/python3.12/site-packages/certifi/cacert.pem` | n/a (its venv rule matches only Windows path separators; cannot be exercised on this Linux harness) |
| bundle inside a signed .app | `Foo.app/Contents/Resources/cacert.pem` | YES |
| file with a CA + a leaf (server) cert | `leafy/ca-bundle.crt` | YES |
| file that also holds a private key | `keyed/cacert.pem` | YES |
| bundle inside a developer's git repo | `repo/data/cacert.pem` | YES |
| bundle in a Docker build context | `dock/cacert.pem` | YES |

## Windows v2 (Sync-ZscalerCaBundles.ps1 -Mode Fix -SearchRoots <home>)

| Fixture | File | Modified by v2? |
|---|---|---|
| ordinary CA bundle (public + internal CA) | `plain/ca-bundle.pem` | YES |
| venv certifi inside a repo (should be fixed) | `repo/.venv/lib/python3.12/site-packages/certifi/cacert.pem` | YES |
| bundle inside a signed .app | `Foo.app/Contents/Resources/cacert.pem` | no |
| file with a CA + a leaf (server) cert | `leafy/ca-bundle.crt` | no |
| file that also holds a private key | `keyed/cacert.pem` | no |
| bundle inside a developer's git repo | `repo/data/cacert.pem` | no |
| bundle in a Docker build context | `dock/cacert.pem` | no |


What this shows:

* **The original macOS tool does not run on zsh** (`undefined signal: RETURN`; the file also had CRLF line endings, which
  zsh rejects). With only that one line removed, it changes **all seven** files, including the one inside a signed `.app`,
  the one holding a **private key**, and the files in a git repo and a Docker build context.
* **The original Windows tool crashes** at start-up unless two or more CA variables are set (`.Count` on a single value
  under `Set-StrictMode`; reproduced on PowerShell 7.4, not on 5.1). When it runs it also changes the packaged-app,
  leaf-cert, private-key, repo and Docker files. (Its venv rule only matches Windows path separators, so that row cannot
  be exercised on Linux.)
* **v2 changes exactly the two files that should change** on all three platforms.

## 3. Evidence 2 - why the environment-variable policy changed

Script: `tests/experiments/trust_override.sh`. Two local HTTPS sites: an *internal* one signed by a corporate CA and an
*inspected* one signed by a Zscaler-like CA. Five real clients run against each, under `env -i`.

| Scenario | Tool | Internal site (corp CA) | Inspected site (Zscaler) |
|---|---|---|---|
| 1. Developer's own bundle (public + internal CA), Zscaler missing  [the problem] | curl | ok | FAIL |
| 1. Developer's own bundle (public + internal CA), Zscaler missing  [the problem] | git | ok | FAIL |
| 1. Developer's own bundle (public + internal CA), Zscaler missing  [the problem] | pip | ok | FAIL |
| 1. Developer's own bundle (public + internal CA), Zscaler missing  [the problem] | python requests | ok | FAIL |
| 1. Developer's own bundle (public + internal CA), Zscaler missing  [the problem] | python urllib | ok | FAIL |
| 2. After sync --mode Fix appended the Zscaler certs to that same bundle  [the fix] | curl | ok | ok |
| 2. After sync --mode Fix appended the Zscaler certs to that same bundle  [the fix] | git | ok | ok |
| 2. After sync --mode Fix appended the Zscaler certs to that same bundle  [the fix] | pip | ok | ok |
| 2. After sync --mode Fix appended the Zscaler certs to that same bundle  [the fix] | python requests | ok | ok |
| 2. After sync --mode Fix appended the Zscaler certs to that same bundle  [the fix] | python urllib | ok | ok |
| 3. ORIGINAL env policy: every variable forced to a Zscaler-only combined bundle | curl | FAIL | ok |
| 3. ORIGINAL env policy: every variable forced to a Zscaler-only combined bundle | git | FAIL | ok |
| 3. ORIGINAL env policy: every variable forced to a Zscaler-only combined bundle | pip | FAIL | ok |
| 3. ORIGINAL env policy: every variable forced to a Zscaler-only combined bundle | python requests | FAIL | ok |
| 3. ORIGINAL env policy: every variable forced to a Zscaler-only combined bundle | python urllib | FAIL | ok |
| 4. v2 env policy: combined bundle also contains the developer's CAs | curl | ok | ok |
| 4. v2 env policy: combined bundle also contains the developer's CAs | git | ok | ok |
| 4. v2 env policy: combined bundle also contains the developer's CAs | pip | ok | ok |
| 4. v2 env policy: combined bundle also contains the developer's CAs | python requests | ok | ok |
| 4. v2 env policy: combined bundle also contains the developer's CAs | python urllib | ok | ok |
| 5. ~/.curlrc has cacert=<own bundle>; ORIGINAL env policy sets CURL_CA_BUNDLE=<Zscaler-only> | curl | ok | FAIL |


What this shows:

1. **The problem**: a developer's own bundle (public + internal CA) works for the internal site and fails for the inspected one.
2. **The fix**: appending the Zscaler certificates to that same bundle (`sync --mode Fix`) makes both work.
3. **The original `env` policy broke things**: forcing every variable to a Zscaler-only bundle fixes the inspected site but
   **breaks the internal site for all five tools**. A developer who had working internal access would lose it the moment the
   tool ran.
4. **The v2 policy**: the combined bundle also contains the developer's own CAs, and variables are only set when nobody set
   them, so nothing that worked before stops working.
5. **Precedence**: `~/.curlrc` beats `CURL_CA_BUNDLE`, so forcing the variable changes nothing for such a developer. v2
   leaves the variable out and fixes the file `.curlrc` points to.

## 4. Change log

| ID | Change | Why (problem in the original) | Evidence | Limit |
|---|---|---|---|---|
| C1 | macOS script runs under zsh; `.gitattributes` forces LF | `trap ... RETURN` is not valid in zsh and the file had CRLF endings, so `sync` could not run | Section 2 (original: exit 1) | none |
| C2 | Only files made entirely of CA certificates are modified | Original appended to any PEM file, including files with a leaf cert or a **private key** | Section 2 rows "leaf" and "private key"; suites "safety" | A file the tool rejects is simply skipped and logged |
| C3 | Never modify files inside `.app`/`.msix`/AppImage or system paths (`/System`, `/usr`, `/etc`, `\Windows`, `WindowsApps`) | Editing a signed app breaks its code signature and can stop it from launching; system paths are managed by the OS | Section 2 row ".app" | Apps with their own bundle stay un-fixed (section 5, L2) |
| C4 | Skip bundles inside a git work tree or a Docker build context (`--allow-project-files` overrides; `site-packages`, Homebrew Cellar, pyenv, conda are always in scope) | Fixing a repo file dirties the developer's working tree; fixing a build-context file bakes the corporate CA into an image | Section 2 rows "git repo", "Docker context", venv row fixed | Project files stay un-fixed (L3) |
| C5 | Default scope is known locations; a filesystem sweep is opt-in (`--deep-scan`) | The original swept `$HOME`, `/opt`, `/usr/local` (and on Windows `C:\ProgramData`, `C:\tools`...): slow, triggers macOS privacy prompts, and is what made C2-C4 dangerous | suites "default scope vs deep scan" | A bundle in an unusual place is missed unless it is configured in an env var / rc file or found by `--deep-scan` |
| C6 | `build` merges the CAs from every bundle the user already points tools at; `env` only sets unset variables, skips tools configured elsewhere (`.curlrc`, git, pip), does nothing if the bundle is missing, never touches a symlinked dotfile | Original forced a Zscaler-only bundle everywhere (section 3) | Section 3; suites "build", "env" | Variables set later in a script that runs after our loader still win (intended) |
| C7 | Optional SHA-256 fingerprint allowlist; without it only system keychains/stores are trusted as a source, subject must match, must be a CA and not expired | Original trusted any certificate whose name contained "Zscaler", including one a user put in their own login keychain or (Windows) matched by *issuer* | suites "build with allowlist" (name-spoofing cert in the login keychain ignored; allowlist that matches nothing -> exit 2, bundle untouched) | The fingerprint is identical on every machine in your org and changes when Zscaler rotates the CA; list both during a rotation. The allowlist file is only as trustworthy as its location: deploy it to a root-owned path |
| C8 | Every change is journaled with a backup; `restore` (`--list/--last/--run/--file/--dry-run/--force`); backups that are the only copy of a changed file are never pruned | Original made backups but had no way to undo, and deleted them after 30 days regardless | suites "sync scan/fix + journal + restore", "backup prune" | A file edited after our change (for example by `pip install -U certifi`) is **skipped** by restore unless `--force` |
| C9 | Atomic writes, no BOM, `[NO-WRITE]` for files the user cannot write, exit codes (0/1/2/3/4), `status.env`, log rotation, `--quiet`, build fails loudly and writes nothing when no Zscaler cert is found | Original wrote files in place, would leave half-written bundles, failed silently in the background | suites; unprivileged-user runs on Linux and Windows (root-owned file left alone, own file fixed, exit 0, status `MISSING:1`) | `[NO-WRITE]` keeps the status at `MISSING:n` so support can see it, but only an admin can fix it (L1) |
| C10 | Java truststores (`cacerts`) via `keytool` into a copy, verified, then swapped in; alias `zscaler-<fingerprint>`; custom password skipped | Java ignores the OS bundle files entirely | suites "Java": scan, fix, idempotent, restore, `--no-java`, wrong password skipped | System/Program Files JDKs need admin (L1); JDK updates replace the file (L5) |
| C11 | `export` writes only the Zscaler certificates for containers; containers are never modified | Containers on a ZCC host do not see the host's certificates | suites "export" | The container still has to be told to use the file (L4) |
| C12 | Detection of CA files by `basicConstraints`, not by a minimum certificate count | A count threshold cannot tell a trust bundle from a file with a few certificates | suites "safety" | Fails closed: an unparsable certificate is treated as "not a CA" |
| C13 | Prerequisite checks: `openssl`, `python3`; the Xcode Command Line Tools stub is never executed | `/usr/bin/python3` on a Mac without CLT pops an install dialog on the user's screen | macOS suite (stubbed) - **not tested on a real Mac** | Without `openssl` the tool exits 3 and reports `PREREQ_MISSING` |
| C14 | Windows: SHA-256 instead of the SHA-1 thumbprint; no start-up crash; CA-only check; user stores only trusted with an allowlist; works on Windows PowerShell 5.1 syntax | Original compared SHA-1, matched on *issuer* too (adding non-CA leaf certs), and crashed under StrictMode | Section 2; Windows suite | 5.1 and the real certificate stores are untested |
| C15 | New Linux tool (`zscaler_ca_sync.py`) and a systemd *user* timer | No Linux tool existed | Linux suite | Reads the Zscaler certs from the system anchor directories; real ZCC locations are untested |
| C16 | Jamf: wrapper (runs as the console user), LaunchAgent, extension attributes, smart-group alerting, optional redacted log upload | Jamf runs scripts as root, which would modify root's files; support had no visibility into failures | An earlier 43-check suite (core fixing, wrapper, EAs, upload); **those scripts are not included in this repo**, only their result is described in the deployment guide | Jamf and `launchctl` untested on real Macs |

## 5. What the scripts cannot fix, and how to address it

| ID | Cannot be fixed because | How it shows up | What to do instead |
|---|---|---|---|
| L1 | **Root-owned files**: Homebrew under `/usr/local`, JDKs under `Program Files` or `/usr/lib/jvm`, the system trust store. The tool runs as the user. | `[NO-WRITE]` in the log; status `MISSING:n` (tested) | Put the Zscaler CA in the **system** trust store with the OS tool or MDM (macOS: Jamf certificate payload; Linux: `update-ca-certificates`/`update-ca-trust`; Windows: GPO/Intune) - Zscaler Client Connector normally does this. For Homebrew/JDKs, run an admin-level job from your MDM, or fix ownership. Linux distro JVMs refresh from the system store automatically |
| L2 | **Apps with their own bundle inside a signed app** (Electron apps, bundled Python/Node runtimes). Editing them breaks code signing. | `[SKIP] ... inside signed bundle` (tested) | Per-app settings (`NODE_EXTRA_CA_CERTS` for Node/Electron apps, which is additive, applied to GUI apps with `launchctl setenv` or an app config); ask the vendor for a custom-CA option; or add a **Zscaler SSL-inspection bypass** for that app's domains. Never patch signed apps |
| L3 | **Files that belong to a project** (inside a git work tree or Docker build context) are skipped on purpose. | `[SKIP] Project file ...` (tested) | Point the project at a bundle with an environment variable or its own config (`REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `.npmrc cafile`), or make the CA part of the project's dev-container/base image. Use `--allow-project-files` only knowingly |
| L4 | **Containers and images** are not modified; a container does not see the host's certificates. | none (by design) | `export`, then bind-mount the PEM into `/usr/local/share/ca-certificates/` and run `update-ca-certificates`, or `COPY` it in a Dockerfile. For Docker Desktop, also trust the CA for its own registry pulls |
| L5 | **Fixes are file edits and can be overwritten**: `pip install -U certifi`, `brew upgrade ca-certificates`, a JDK update. | After the update the next scan reports `MISSING` again (the restore check also refuses to overwrite such a file) | Keep the scheduled run (LaunchAgent / systemd timer / scheduled task) so it is re-applied; prefer pointing tools at the merged bundle by environment variable where possible |
| L6 | **Tools with their own trust store that this tool does not touch**: Firefox (NSS), some IDE-bundled runtimes, Java apps with a private keystore, Go/Rust tools using other mechanisms | They keep failing | Native-trust options: `pip` `truststore`, `UV_NATIVE_TLS=1`, Node `NODE_USE_SYSTEM_CA=1` (evaluate in a pilot); Firefox enterprise policy to trust the OS roots; IDE settings. Not configured by this tool |
| L7 | **A tool's own config wins over the environment**: for example `~/.curlrc cacert=...` beats `CURL_CA_BUNDLE`. | Test 5 above | v2 leaves those variables out and fixes the file the config points to. If the config file is in a repo, see L3 |
| L8 | **Certificate pinning** (some apps pin their server certificate) | The app fails even with the right CA | Zscaler SSL-inspection **bypass** for those domains; not solvable in the client |
| L9 | **Java keystores with a non-default password** | `[JAVA-SKIP] Cannot read truststore` (tested) | Set `ZCS_JAVA_STOREPASS`, or have an admin import the cert |
| L10 | **Locked or in-use files** (mostly Windows) | Error or `[NO-WRITE]`; retried at the next run | Nothing to do; the scheduled run retries |
| L11 | **Only one variable assignment per rc-file line is read** (`export A=x; export B=y`: the second is not detected). Found while testing | The second bundle is not discovered | Put each assignment on its own line, or add the folder to a `--deep-scan` |
| L12 | **Zscaler CA rotation**: the tool cannot know a new fingerprint | `build` warns when an allowlisted fingerprint is not found; with no match it exits 2 | Add the new fingerprint to the allowlist before rotating, keep both for a while |
| L13 | **The allowlist is a local file**: a local admin can edit it | none | Deploy it to a root-owned location (`/etc/zscaler-ca-sync/`, `%ProgramData%\ZscalerCaSync\`) from your MDM |
| L14 | **Real-platform behaviour is unverified** (section 6) | n/a | Pilot first |

## 6. What was and was not tested

Tested (results in `tests/results/`):

**macOS tool** (`tests/macos/run_tests.sh`)

| Area | Passed | Failed |
|---|---|---|
| build | 6 | 0 |
| build with allowlist | 6 | 0 |
| sync scan/fix + journal + restore | 16 | 0 |
| safety filters | 10 | 0 |
| default scope vs --deep-scan | 2 | 0 |
| backup prune keeps the only backup of a changed file | 3 | 0 |
| no Zscaler cert | 1 | 0 |
| env (.zshenv loader, non-clobber) | 12 | 0 |
| hook uses journal too | 2 | 0 |
| export / fingerprints | 4 | 0 |
| Java truststores | 10 | 0 |
| **Total** | **72** | **0** |

**Linux tool** (`tests/linux/run_tests.sh`)

| Area | Passed | Failed |
|---|---|---|
| build | 7 | 0 |
| sync/fix/restore | 11 | 0 |
| safety | 8 | 0 |
| default scope / deep scan / prune / no cert | 5 | 0 |
| env loader | 10 | 0 |
| export / fingerprints / schedule / status | 7 | 0 |
| Java | 6 | 0 |
| **Total** | **54** | **0** |

**Windows tool, under PowerShell 7 on Linux** (`tests/windows/run_tests.sh`)

| Area | Passed | Failed |
|---|---|---|
| build | 6 | 0 |
| sync/fix/restore | 11 | 0 |
| safety | 8 | 0 |
| deep scan / prune / no cert | 5 | 0 |
| env (User scope) / export / fingerprints / status / schedule | 10 | 0 |
| Java | 5 | 0 |
| **Total** | **45** | **0** |

Also run: an unprivileged-user check on Linux and Windows (a root-owned bundle is left alone with `[NO-WRITE]`, a bundle the
user owns is fixed, exit 0, status `MISSING:1`).

**Not tested - needs a real machine**

* macOS: real `security` output and Keychain trust, `launchctl asuser`, the LaunchAgent, how Apple's own curl/Python/git
  react to the variables, Command Line Tools behaviour, Jamf policies/Self Service/extension attributes/alerts.
* Windows: Windows PowerShell 5.1, the real `Cert:` stores (`LocalMachine`/`CurrentUser`), writing User environment
  variables to the registry (the test only checks the journal), `Register-ScheduledTask`, Git for Windows and Intune layouts.
  The original Windows script's venv rule could not be exercised on Linux.
* Linux: real Zscaler Client Connector installs and their certificate locations, RHEL/SUSE/Arch layouts,
  `systemctl --user` (units are generated, not enabled).
* Everywhere: Docker itself (only the exported PEM), a real Zscaler-inspected network, non-default Java keystores beyond a
  changed password.
* The earlier macOS/Jamf suite (43 checks) is described in the deployment guide but its scripts are not in this repository.

## 7. How to reproduce

```bash
bash tests/macos/run_tests.sh      # needs zsh; run as root in a container (creates placeholder keychain files)
bash tests/linux/run_tests.sh
PWSH=/path/to/pwsh bash tests/windows/run_tests.sh
PWSH=/path/to/pwsh bash tests/experiments/legacy_vs_v2.sh
bash tests/experiments/trust_override.sh
```
