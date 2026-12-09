# Sync-ZscalerCaBundles

Scans Windows certificate bundles—including virtual environments, developer/application paths, and CA environment variables—for missing Zscaler certificates from the Windows Certificate Store, and optionally appends them with backups and logging.

## Why This Exists

Behind Zscaler SSL inspection on Windows, tools such as Python (`certifi`, `requests`, `pip`), Conda, Git, Node/npm, and custom applications often use standalone PEM/CRT CA bundles rather than the Windows Certificate Store. If the Zscaler root or intermediate chain is missing from those bundles, TLS connections fail with certificate verification errors.

## Features

- Extracts matching Zscaler certificates from `Cert:\LocalMachine\Root`, `Cert:\LocalMachine\CA`, `Cert:\CurrentUser\Root`, and `Cert:\CurrentUser\CA`.
- Inspects `REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, and `PIP_CERT` across `Process`, `User`, and `Machine` environment scopes.
- Recursively discovers CA bundle files across search roots and virtual environments (`.venv`, `venv`, `env`, `conda`, `miniconda`, `anaconda`, `pyenv`, `poetry`, `virtualenv`).
- Compares certificates by thumbprint so already-present certificates are not duplicated.
- Supports **Scan** mode (`-Mode Scan`) and **Fix** mode (`-Mode Fix`).
- Creates timestamped backups before modifying any bundle and writes detailed logs.

## Default Paths

- **Log file:** `%LOCALAPPDATA%\ZscalerCaSync\zscaler_ca_sync.log`
- **Backups (`-Mode Fix` only):** `%LOCALAPPDATA%\ZscalerCaSync\Backups\<yyyyMMdd_HHmmss>\`

## Usage

### Scan Only (Default)

```powershell
.\Sync-ZscalerCaBundles.ps1 -Mode Scan
