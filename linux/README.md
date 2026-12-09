# zscaler_ca_sync.py (Linux)

Keeps the Zscaler root and intermediate certificates present in the CA bundles that developer tools read
(`certifi` inside virtualenvs, bundles named by `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE` / `.curlrc` / git / pip config,
Java truststores), so TLS keeps working under Zscaler SSL inspection. One Python 3 file, standard library only.

## Why This Exists

Linux tools mostly read the system store, but many developer tools ship or point to their own bundle (Python
`certifi`, conda, pipx/uv tools, a `SSL_CERT_FILE` override, a user-installed JDK). If the Zscaler certificates are
missing there, TLS fails with certificate verification errors. This tool finds those bundles and adds the missing
certificates, safely and reversibly. It never changes the system trust store (that is `update-ca-certificates` /
`update-ca-trust`, which needs root).

## Requirements

* Python 3.8+ and `openssl`. `keytool` (from any JDK) only if you want Java truststores handled.
* Zscaler Client Connector (or your admin) has put the Zscaler certs in the system trust store. The tool reads them from
  `/usr/local/share/ca-certificates`, `/etc/pki/ca-trust/source/anchors`, and the system bundles. Use
  `--trust-source FILE_OR_DIR` (repeatable) if yours live elsewhere.
* No root needed. Files the user cannot write are logged as `[NO-WRITE]` and left alone.

## Features

* Only modifies files made entirely of CA certificates. Skips files with private keys, leaf certificates, system-managed
  paths (`/usr`, `/etc`, `/snap`, `/nix/store`, AppImages), and files inside a **git work tree** or **Docker build
  context** (`--allow-project-files` overrides; installed copies such as `site-packages` are always in scope).
* Default scope is known locations only. `--deep-scan` (or giving folders) also searches `$HOME` and `/opt`.
* `build` makes one bundle = system bundle + Zscaler certs + the CA certs from bundles the user already points tools at
  (so internal CAs are never lost). `env` adds a loader line to `~/.profile`, `~/.bashrc` and `~/.zshenv` that sources a
  generated `env.sh`; it only sets variables nobody has set, leaves out tools configured in `~/.curlrc`/git/pip config,
  does nothing if the bundle is missing, and skips symlinked dotfiles (`--follow-symlink`).
* **Every change is journaled** with a backup; `restore` undoes it.
* Optional **fingerprint allowlist** (SHA-256). The fingerprint is a hash of the certificate itself: the same on every
  machine in your organization and changed only when Zscaler rotates the CA (list both during a rotation).
* Java `cacerts` fixed via `keytool` (alias `zscaler-<fingerprint>`); distro-managed JVMs under `/usr/lib/jvm` are left to
  `update-ca-certificates`.
* `export` writes only the Zscaler certs for Docker containers on the host. Containers are never modified.
* `schedule --install` adds a systemd **user** timer (daily + shortly after boot).

## Default Paths

| What | Path |
|---|---|
| Log (rotated at 1 MB) | `~/.local/state/zscaler-ca-sync/zscaler_ca_sync.log` |
| Status (for monitoring) | `~/.local/state/zscaler-ca-sync/status.env` |
| Change journal | `~/.local/state/zscaler-ca-sync/journal.jsonl` |
| Backups (30 days; the only backup of a still-changed file is never pruned) | `~/.local/share/zscaler-ca-sync/Backups/<run-id>/` |
| Combined bundle / env.sh / Docker export | `~/.local/share/zscaler-ca-sync/` |
| Allowlist | `~/.config/zscaler-ca-sync/trusted_fingerprints.txt` or `/etc/zscaler-ca-sync/trusted_fingerprints.txt` |

(`XDG_*` variables are honored.)

## Usage

```bash
./zscaler_ca_sync.py sync                 # scan only (default): report what is missing
./zscaler_ca_sync.py sync --mode fix      # append the missing certs (backup + journal first)
./zscaler_ca_sync.py build --apply-env    # combined bundle + shell loader; open a new shell afterwards
./zscaler_ca_sync.py schedule --install   # daily systemd user timer
./zscaler_ca_sync.py fingerprints --write # pin the trusted Zscaler fingerprints (review them first)
./zscaler_ca_sync.py restore --list       # then: restore --last --dry-run, restore --last
./zscaler_ca_sync.py export               # Zscaler certs only, for containers
./zscaler_ca_sync.py status
```

Docker on a host with Zscaler: `docker run -v ~/.local/share/zscaler-ca-sync/zscaler-ca.pem:/usr/local/share/ca-certificates/zscaler.crt:ro IMAGE sh -c 'update-ca-certificates && ...'`
(or `COPY` + `RUN update-ca-certificates` in a Dockerfile).

## Exit codes

`0` ok · `1` other error · `2` `build`/`export`: no valid Zscaler cert found · `3` missing prerequisite (`openssl`) ·
`4` `sync`: a fix failed (a `[NO-WRITE]` file is not a failure).

## Fleet use

Run it as the logged-in user, not root (root would only change root's files). Deploy the script, a
`trusted_fingerprints.txt` in `/etc/zscaler-ca-sync/`, and `schedule --install` (or your own cron/Ansible/Intune-for-Linux
job running `build --quiet; sync --mode fix --quiet`). `status.env` has `build_result` / `sync_result`
(`OK`, `MISSING:n`, `ERRORS:n`, `NO_ZSCALER_CERT`, `PREREQ_MISSING`) and timestamps for whatever monitoring you use.

## Status

Tested on Linux (Python 3.13, real `openssl` and `keytool`): 54 automated checks plus an unprivileged-user run for
`[NO-WRITE]`. **Not tested:** real Zscaler Client Connector installs and their certificate locations, RHEL/SUSE/Arch layouts,
`systemctl --user` (unit files are generated but not enabled in the test), Docker itself. Pilot first.
