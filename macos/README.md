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
* Discovers CA bundle files via Homebrew locations, `certifi` from every Python it can find (system, venv, pyenv,
  conda), and a recursive search of the search roots.
* Compares certificates by SHA-256 fingerprint so already-present certificates are not duplicated.
* Supports Scan mode (`--mode Scan`, the default) and Fix mode (`--mode Fix`).
* Creates timestamped backups before modifying any bundle, writes files atomically, and writes detailed logs.
* Only modifies files made entirely of CA certificates. It always skips files inside `.app` bundles or system
  locations, files containing private keys, leaf certificates, and files it has no permission to write.
* `build` creates a combined bundle (macOS system roots plus the Zscaler certs), `env` writes the CA variables to
  `~/.zshenv`, and `hook` adds optional wrappers for `brew`, `pip`, `pip3` and `uv`.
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
`env`, `hook`).

By default `sync` skips `~/Library`, `~/Desktop`, `~/Documents`, `~/Downloads`, `~/Movies`, `~/Music` and
`~/Pictures` to avoid macOS privacy prompts. Pass specific folders as arguments, or use
`--scan-protected-folders`, to include them.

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

Tested in a Linux sandbox (zsh 5.9, stubbed macOS `security` command, 43 automated checks). **Not yet tested on real
macOS or Jamf.** Pilot on a few Macs before wider rollout.
