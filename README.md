# Zscaler CA bundle sync

Behind Zscaler SSL inspection, many developer tools ignore the operating system's certificate store and read their
own CA bundle files instead. If the Zscaler certificates are missing from those files, TLS connections fail with
certificate verification errors. The tools in this repo find those bundles and add the missing Zscaler certificates,
with backups and logging.

| Platform | Tool | Gets the Zscaler certs from | Docs |
|---|---|---|---|
| Windows | [`Sync-ZscalerCaBundles.ps1`](windows/) | Windows Certificate Store | [windows/README.md](windows/README.md) |
| macOS | [`zscaler_ca_sync.zsh`](macos/) | macOS Keychain | [macos/README.md](macos/README.md), [Jamf deployment guide](macos/docs/deployment-guide.md) |

Both tools share the same approach: a safe **Scan** mode that only reports, a **Fix** mode that appends missing
certificates after taking a timestamped backup, and a log of everything they do.

## Repository layout

```
windows/   PowerShell tool and its README
macos/     zsh tool, Jamf wrapper/extension attributes/LaunchAgent, and the deployment guide
```
