# Zscaler CA bundle sync

Behind Zscaler SSL inspection, many developer tools ignore the operating system's certificate store and read their
own CA bundle files instead. If the Zscaler certificates are missing from those files, TLS connections fail with
certificate verification errors. The tools in this repo find those bundles and add the missing Zscaler certificates,
with backups and logging.

| Platform | Tool | Gets the Zscaler certs from | Docs |
|---|---|---|---|
| Windows | [`Sync-ZscalerCaBundles.ps1`](windows/) | Windows Certificate Store | [windows/README.md](windows/README.md) |
| macOS | [`zscaler_ca_sync.zsh`](macos/) | macOS Keychain | [macos/README.md](macos/README.md), [Jamf deployment guide](macos/docs/deployment-guide.md) |
| Linux | [`zscaler_ca_sync.py`](linux/) | System trust store (anchor directories / bundles) | [linux/README.md](linux/README.md) |

All three tools share the same approach: a safe **Scan** mode that only reports, a **Fix** mode that appends missing
certificates (CA-only files, never `.app`/system paths, git repos or Docker build contexts) after a backup, a **journal +
`restore`** to undo every change, an optional SHA-256 **fingerprint allowlist** (the same on every machine in your org),
Java truststore handling, and an `export` for Docker containers on the host.

## Repository layout

```
windows/   PowerShell tool and its README
linux/     Python tool and its README
macos/     zsh tool, Jamf wrapper/extension attributes/LaunchAgent, and the deployment guide
```

## Documentation and test evidence

* [docs/CHANGES-AND-EVIDENCE.md](docs/CHANGES-AND-EVIDENCE.md): every change, the reason, the test that shows it, what the scripts cannot fix and how to address that.
* [tests/README.md](tests/README.md): how to run the suites; saved results are in `tests/results/`.
