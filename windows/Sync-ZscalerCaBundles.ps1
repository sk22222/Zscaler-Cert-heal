<#
.SYNOPSIS
    Scans Windows CA bundles (including virtual environments and CA environment variables)
    for missing Zscaler certificates from the Windows Certificate Store and optionally appends
    them with backup and logging.

.PARAMETER Mode
    Scan (default) or Fix.

.PARAMETER SearchRoots
    Root folders to scan recursively for CA bundle files. Defaults to common user and dev paths.

.PARAMETER ZscalerSubjectPattern
    Regex used to match Zscaler issuer/subject certificates in the Windows cert store.
    Default matches Zscaler / Zscaler Inc.

.PARAMETER BackupDir
    Directory where original bundles are backed up before modification.

.PARAMETER LogPath
    Path to the log file recording scans, backups, and changes.
#>
[CmdletBinding()]
param(
    [ValidateSet("Scan", "Fix")]
    [string]$Mode = "Scan",

    [string[]]$SearchRoots = @(
        $env:USERPROFILE,
        "C:\ProgramData",
        "C:\tools",
        "C:\dev",
        "C:\src"
    ),

    [string]$ZscalerSubjectPattern = "Zscaler",

    [string]$BackupDir = (Join-Path $env:LOCALAPPDATA "ZscalerCaSync\Backups"),

    [string]$LogPath = (Join-Path $env:LOCALAPPDATA "ZscalerCaSync\zscaler_ca_sync.log")
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Ensure log and backup directories exist
$logDir = Split-Path -Path $LogPath -Parent
if (-not (Test-Path -LiteralPath $logDir)) {
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
}
if ($Mode -eq "Fix" -and -not (Test-Path -LiteralPath $BackupDir)) {
    New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
}

$runId = Get-Date -Format "yyyyMMdd_HHmmss"

function Write-SyncLog {
    param(
        [Parameter(Mandatory)]
        [string]$Message,
        [ValidateSet("INFO", "WARN", "CHANGE", "ERROR")]
        [string]$Level = "INFO"
    )
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $line = "[$timestamp] [$runId] [$Level] $Message"
    Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8

    switch ($Level) {
        "WARN"   { Write-Warning $Message }
        "ERROR"  { Write-Error $Message -ErrorAction Continue }
        "CHANGE" { Write-Host $line -ForegroundColor Green }
        default  { Write-Host $line }
    }
}

function Convert-CertToPem {
    param([Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)
    $base64 = [Convert]::ToBase64String($Cert.RawData, [System.Base64FormattingOptions]::InsertLineBreaks)
    return "-----BEGIN CERTIFICATE-----`n$base64`n-----END CERTIFICATE-----"
}

function Get-PemFingerprints {
    param([Parameter(Mandatory)][string]$Content)
    $fps = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $pattern = "-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----"
    $matches = [System.Text.RegularExpressions.Regex]::Matches($Content, $pattern, [System.Text.RegularExpressions.RegexOptions]::Singleline)

    foreach ($m in $matches) {
        $b64 = ($m.Groups[1].Value -replace "\s+", "")
        if ([string]::IsNullOrWhiteSpace($b64)) { continue }
        try {
            $bytes = [Convert]::FromBase64String($b64)
            $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes)
            [void]$fps.Add($cert.Thumbprint)
            $cert.Dispose()
        }
        catch {
            # Ignore malformed blocks while parsing
        }
    }
    return $fps
}

function Get-ZscalerStoreCerts {
    param([string]$Pattern)

    $storePaths = @(
        "Cert:\LocalMachine\Root",
        "Cert:\LocalMachine\CA",
        "Cert:\CurrentUser\Root",
        "Cert:\CurrentUser\CA"
    )

    $found = @{}
    foreach ($path in $storePaths) {
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $certs = Get-ChildItem -Path $path -ErrorAction SilentlyContinue | Where-Object {
            $_.Subject -match $Pattern -or $_.Issuer -match $Pattern
        }
        foreach ($c in $certs) {
            if (-not $found.ContainsKey($c.Thumbprint)) {
                $found[$c.Thumbprint] = [PSCustomObject]@{
                    Thumbprint = $c.Thumbprint
                    Subject    = $c.Subject
                    Issuer     = $c.Issuer
                    StorePath  = $path
                    Pem        = Convert-CertToPem -Cert $c
                }
            }
        }
    }
    return @($found.Values)
}

function Get-CaEnvVarBundles {
    $varNames = @(
        "REQUESTS_CA_BUNDLE",
        "SSL_CERT_FILE",
        "CURL_CA_BUNDLE",
        "PIP_CERT"
    )

    $scopes = @("Process", "User", "Machine")
    $resolvedPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($name in $varNames) {
        foreach ($scope in $scopes) {
            $rawVal = [Environment]::GetEnvironmentVariable($name, $scope)
            if ([string]::IsNullOrWhiteSpace($rawVal)) { continue }

            $expandedVal = [Environment]::ExpandEnvironmentVariables($rawVal.Trim().Trim('"'))
            Write-SyncLog -Message "[ENV $scope] $name = '$expandedVal'" -Level "INFO"

            if (Test-Path -LiteralPath $expandedVal -PathType Leaf) {
                $fullPath = (Resolve-Path -LiteralPath $expandedVal).Path
                [void]$resolvedPaths.Add($fullPath)
            }
            else {
                Write-SyncLog -Message "[ENV $scope] $name points to a missing or non-file path: '$expandedVal'" -Level "WARN"
            }
        }
    }

    return @($resolvedPaths)
}

function Find-CandidateBundles {
    param(
        [string[]]$Roots,
        [string[]]$ExtraFiles
    )

    # Known CA bundle file names across Python/certifi, Conda, OpenSSL, Git, Node, etc.
    $bundleNames = @(
        "cacert.pem",
        "ca-bundle.crt",
        "ca-bundle.pem",
        "curl-ca-bundle.crt",
        "ca-certificates.crt"
    )

    # Skip cache/backup/git internals to avoid noise and loops
    $skipDirPattern = "\\(\.git|__pycache__|node_modules|ZscalerCaSync\\Backups)(\\|$)"

    $candidates = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($extra in ($ExtraFiles | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })) {
        if (Test-Path -LiteralPath $extra -PathType Leaf) {
            [void]$candidates.Add((Resolve-Path -LiteralPath $extra).Path)
        }
    }

    foreach ($root in ($Roots | Select-Object -Unique)) {
        if ([string]::IsNullOrWhiteSpace($root) -or -not (Test-Path -LiteralPath $root)) {
            continue
        }

        Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue | Where-Object {
            $full = $_.FullName
            if ($full -match $skipDirPattern) { return $false }

            $isNamedBundle = $bundleNames -contains $_.Name
            $isVenvCertFile = ($full -match "\\(\.venv|venv|env|conda|miniconda|anaconda|pyenv|poetry|virtualenv)\\") -and
                              ($_.Extension -in @(".pem", ".crt")) -and
                              ($_.Name -match "(ca|cert|bundle|cacert)")

            return ($isNamedBundle -or $isVenvCertFile)
        } | ForEach-Object {
            [void]$candidates.Add($_.FullName)
        }
    }

    return @($candidates) | Sort-Object
}

Write-SyncLog -Message "Starting Zscaler CA bundle sync in [$Mode] mode." -Level "INFO"

$zscalerCerts = Get-ZscalerStoreCerts -Pattern $ZscalerSubjectPattern
if ($zscalerCerts.Count -eq 0) {
    Write-SyncLog -Message "No certificates matching '$ZscalerSubjectPattern' found in Windows certificate stores." -Level "ERROR"
    exit 1
}

Write-SyncLog -Message "Found $($zscalerCerts.Count) Zscaler certificate(s) in Windows stores:" -Level "INFO"
foreach ($zc in $zscalerCerts) {
    Write-SyncLog -Message "  - [$($zc.Thumbprint)] $($zc.Subject) (from $($zc.StorePath))" -Level "INFO"
}

$envBundles = Get-CaEnvVarBundles
$bundles = Find-CandidateBundles -Roots $SearchRoots -ExtraFiles $envBundles
Write-SyncLog -Message "Discovered $($bundles.Count) candidate CA bundle(s) (including $($envBundles.Count) from CA environment variables)." -Level "INFO"

$missingCount = 0
$updatedCount = 0

foreach ($bundlePath in $bundles) {
    try {
        $rawContent = Get-Content -LiteralPath $bundlePath -Raw -Encoding UTF8 -ErrorAction Stop
        if ($null -eq $rawContent) { $rawContent = "" }

        # Verify it actually contains PEM certificates so we don't touch unrelated files
        if ($rawContent -notmatch "-----BEGIN CERTIFICATE-----") {
            Write-SyncLog -Message "[SKIP] File does not contain PEM certificates: $bundlePath" -Level "WARN"
            continue
        }

        $existingFps = Get-PemFingerprints -Content $rawContent
        $missingCerts = @($zscalerCerts | Where-Object { -not $existingFps.Contains($_.Thumbprint) })

        if ($missingCerts.Count -eq 0) {
            Write-SyncLog -Message "[OK] Already contains Zscaler chain: $bundlePath" -Level "INFO"
            continue
        }

        $missingCount++
        $thumbList = ($missingCerts | ForEach-Object { $_.Thumbprint }) -join ", "
        Write-SyncLog -Message "[MISSING $($missingCerts.Count)] $bundlePath (Thumbprints: $thumbList)" -Level "WARN"

        if ($Mode -eq "Fix") {
            # Create unique backup preserving relative path structure
            $safeRelPath = ($bundlePath -replace "[:\\]", "_")
            $bundleBackupDir = Join-Path $BackupDir $runId
            if (-not (Test-Path -LiteralPath $bundleBackupDir)) {
                New-Item -ItemType Directory -Path $bundleBackupDir -Force | Out-Null
            }
            $backupFile = Join-Path $bundleBackupDir $safeRelPath
            Copy-Item -LiteralPath $bundlePath -Destination $backupFile -Force

            $additionBuilder = [System.Text.StringBuilder]::new()
            if (-not $rawContent.EndsWith("`n")) {
                [void]$additionBuilder.AppendLine()
            }
            foreach ($mc in $missingCerts) {
                [void]$additionBuilder.AppendLine("# Added by ZscalerCaSync ($runId): $($mc.Subject) [$($mc.Thumbprint)]")
                [void]$additionBuilder.AppendLine($mc.Pem)
            }

            $newContent = $rawContent + $additionBuilder.ToString()
            Set-Content -LiteralPath $bundlePath -Value $newContent -Encoding UTF8 -NoNewline

            $updatedCount++
            Write-SyncLog -Message "[FIXED] Backed up to '$backupFile' and appended $($missingCerts.Count) cert(s) to '$bundlePath'" -Level "CHANGE"
        }
    }
    catch {
        Write-SyncLog -Message "Failed processing '$bundlePath': $($_.Exception.Message)" -Level "ERROR"
    }
}

Write-SyncLog -Message "Summary -> Mode: $Mode | Bundles with missing certs: $missingCount | Bundles updated: $updatedCount | Log: $LogPath" -Level "INFO"
