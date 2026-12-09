# zscaler_ca_sync.zsh (macOS)

Scans macOS CA bundles, including Python virtual environments, Homebrew, developer/application paths, and CA
environment variables, for missing Zscaler certificates from the macOS Keychain, and optionally appends them with
backups and logging. It can also build a combined bundle and set the CA environment variables for you.

## Why This Exists

Behind Zscaler SSL inspection on macOS, tools such as Python (`certifi`, `requests`, `pip`), Homebrew OpenSSL and
curl, Node/npm, the AWS CLI, cargo and git often use standalone PEM/CRT CA bundles rather than the macOS Keychain.
If the Zscaler root or intermediate chain is missing from those bundles, TLS connections fail with certificate
verification errors.

## Features

* Extracts matching Zscaler certificates from the macOS system root, System and login keychains; expired
  certificates are ignored.
* Inspects `REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `PIP_CERT`, `CERT_PATH`, `NODE_EXTRA_CA_CERTS`,
  `npm_config_cafile`, `GIT_SSL_CAINFO`, `AWS_CA_BUNDLE` and `CARGO_HTTP_CAINFO` in the current process, `~/.zshenv`,
  `~/.zprofile` and `~/.zshrc`, plus `cafile` in `~/.npmrc`.
* Discovers CA bundle files from the places tools are actually configured: the variables above, `~/.curlrc`, git and
  pip config, Homebrew locations, and `certifi` in every Python it can find (system, venv, pyenv, conda, pipx, uv).
  A recursive filesystem search is opt-in (`--deep-scan`).
* Fixes **Java truststores** (`cacerts`, via `keytool`, alias `zscaler-<fingerprint>`) for JDKs found in the usual
  locations; `--no-java` turns this off.
* Leaves **project files** alone: bundles inside a git work tree or a Docker build context are skipped (installed
  copies such as `site-packages` are not). `--allow-project-files` overrides.
* **Every change is journaled** (`journal.jsonl`) with a backup, and `restore` undoes it.
* **Optional trust anchor:** `trusted_fingerprints.txt` lists the SHA-256 fingerprints of the Zscaler certs to trust.
  The fingerprint is a hash of the certificate itself, so it is identical on every machine in your org and changes
  only when Zscaler rotates the CA (list both during a rotation).
* Compares certificates by SHA-256 fingerprint so already-present certificates are not duplicated.
* Supports Scan mode (`--mode Scan`, the default) and Fix mode (`--mode Fix`).
* Creates timestamped backups before modifying any bundle, writes files atomically, and writes detailed logs.
* Only modifies files made entirely of CA certificates. It always skips files inside `.app` bundles or system
  locations, files containing private keys, leaf certificates, and files it has no permission to write.
* `build` creates a combined bundle (base roots + Zscaler certs + the CAs from the bundles the developer already uses,
  so nothing they trusted before is lost). `env` adds one loader line to `~/.zshenv` that sources a generated file
  which only sets variables that are not already set and are not decided by `~/.curlrc` / git / pip config.
  `export` writes only the Zscaler certs for containers. `hook` adds optional wrappers for `brew`, `pip`, `pip3` and `uv`.
* Writes a machine-readable `status.env` and ships Jamf scripts for deployment and fleet monitoring.

## Standalone or Jamf

* **Standalone:** `zscaler_ca_sync.zsh` is a single self-contained file. Copy it to a Mac and run it; nothing else
  in this repo is required.
* **Jamf:** the files in `jamf/` are optional add-ons that deploy and monitor the same script across a fleet. They
  call the standalone script and don't change how it works.

## Requirements

`zsh`, `openssl` and `security` ship with macOS, and `python3` needs the Xcode Command Line Tools (or a real Python).

| Tool | Used for |
|---|---|
| `security` | Exports certificates from the system, System and login keychains |
| `openssl` | Reads each certificate's subject and expiry, and checks whether it is a CA (so leaf certs are never edited) |
| `python3` | Runs the embedded helper (parsing, fingerprints, backups, atomic writes); standard library only |

## Default Paths

* Log file: `~/Library/Logs/ZscalerCaSync/zscaler_ca_sync.log` (rotated to `.log.1` at 1 MB)
* Backups (`--mode Fix` only): `~/Library/Application Support/ZscalerCaSync/Backups/<yyyyMMdd_HHmmss>/`
  (deleted after 30 days, see `--keep-days`)
* Combined bundle: `~/Library/Application Support/ZscalerCaSync/zscaler-combined-ca.pem`
* Status file: `~/Library/Application Support/ZscalerCaSync/status.env`
* Change journal: `~/Library/Application Support/ZscalerCaSync/journal.jsonl`
* Fingerprint allowlist (optional): `~/Library/Application Support/ZscalerCaSync/trusted_fingerprints.txt`
* Generated env file: `~/Library/Application Support/ZscalerCaSync/env.sh`
* Docker export: `~/Library/Application Support/ZscalerCaSync/zscaler-ca.pem`

## Usage

Make the script executable once:

```zsh
chmod +x zscaler_ca_sync.zsh
```

### Scan Only (Default)

```zsh
./zscaler_ca_sync.zsh sync --mode Scan
```

### Fix

```zsh
./zscaler_ca_sync.zsh sync --mode Fix
```

### Build the combined bundle and set the environment variables

```zsh
./zscaler_ca_sync.zsh build --apply-env
```

Open a new terminal afterwards. Run `./zscaler_ca_sync.zsh <command> --help` for all options (`build`, `sync`,
`env`, `hook`, `restore`, `export`, `fingerprints`).

### Undo changes

```zsh
./zscaler_ca_sync.zsh restore --list            # what can be undone
./zscaler_ca_sync.zsh restore --last --dry-run  # preview
./zscaler_ca_sync.zsh restore --last            # undo the most recent run (--run ID, --file PATH also work)
```

A file modified after our change (for example by `pip install -U certifi`) is skipped unless you add `--force`.

### Pin the trust anchor (recommended)

```zsh
./zscaler_ca_sync.zsh fingerprints          # review; compare with the Zscaler admin portal
./zscaler_ca_sync.zsh fingerprints --write  # or deploy trusted_fingerprints.txt to every Mac with Jamf
```

### Docker containers on a ZCC host

Containers are never modified. Export the Zscaler certs and mount or copy them in:

```zsh
./zscaler_ca_sync.zsh export
docker run -v "$HOME/Library/Application Support/ZscalerCaSync/zscaler-ca.pem":/usr/local/share/ca-certificates/zscaler.crt:ro IMAGE sh -c 'update-ca-certificates && your-command'
# Dockerfile: COPY zscaler-ca.pem /usr/local/share/ca-certificates/zscaler.crt  &&  RUN update-ca-certificates
```

`sync` only looks at known locations by default. `--deep-scan` (or passing folders as arguments) also searches the
filesystem; it skips `~/Library`, `~/Desktop`, `~/Documents`, `~/Downloads`, `~/Movies`, `~/Music` and `~/Pictures`
unless `--scan-protected-folders` is given.

## Exit codes

`0` ok · `1` other error · `2` `build`: no valid Zscaler cert in the Keychain · `3` missing prerequisite (for example,
Command Line Tools not installed) · `4` `sync`: a bundle could not be fixed.

## Deploying with Jamf

See the [deployment guide](docs/deployment-guide.md) for packaging, policies, Self Service, monitoring and a pilot
checklist.

| File | Use |
|---|---|
| `zscaler_ca_sync.zsh` | Install to `/usr/local/share/ZscalerCaSync/` (root:wheel, 755) |
| `jamf/zscaler_jamf_wrapper.sh` | Jamf script that runs the tool as the logged-in user |
| `jamf/ea_build_status.sh`, `jamf/ea_sync_status.sh` | Jamf extension attributes (fleet health) |
| `jamf/com.yourcompany.zscalercasync.plist` | LaunchAgent (login + daily). Replace `com.yourcompany` with your own prefix |

## Status

Tested in a Linux sandbox (zsh 5.9, stubbed macOS `security` command, 72 automated checks covering build, allowlist, journal/restore, project-file skipping, env loader, export and Java keystores; not covered: write-permission failures as a non-admin user). **Not yet tested on real
macOS or Jamf.** Pilot on a few Macs before wider rollout.
