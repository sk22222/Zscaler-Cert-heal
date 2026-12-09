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
