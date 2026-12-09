<#
.SYNOPSIS
    Keeps the Zscaler root/intermediate certificates present in the CA bundles that developer tools use on
    Windows, so TLS keeps working under Zscaler SSL inspection. Standalone; works in Windows PowerShell 5.1
    and PowerShell 7+. Needs no admin rights for files and settings the user owns.

.DESCRIPTION
    -Mode Scan          (default) Report bundles that lack the Zscaler certificates. Changes nothing.
    -Mode Fix           Append the missing Zscaler certificates (CA-only files, with backup + journal).
    -Mode Build         Build one combined PEM: base bundle + Zscaler certs + CAs from the user's own bundles.
    -Mode Env           Set CA environment variables (User scope) - only variables nobody has set.
    -Mode Restore       Undo changes recorded in the journal (-List, -Last, -Run ID, -File PATH).
    -Mode Export        Write only the Zscaler certificates to a PEM (for Docker containers on this host).
    -Mode Fingerprints  List (or -Write) the SHA-256 fingerprints to trust (allowlist).
    -Mode Schedule      Show (or -Install / -Remove) a per-user scheduled task that runs Build + Fix.
    -Mode Status        Print the machine-readable status file.

    Exit codes: 0 ok | 1 other error | 2 Build/Export: no valid Zscaler cert | 3 missing prerequisite |
                4 Fix: at least one fix failed

.PARAMETER SearchRoots
    Folders to search recursively for bundle-like file names. Giving any root (or -DeepScan) turns the search
    on. By default only known locations are inspected (environment variables, .npmrc/.curlrc/git/pip config,
    Git for Windows, certifi inside every Python/venv/conda/pipx/uv, Java truststores).

.PARAMETER ZscalerSubjectPattern
    Regex matched against certificate subjects when no fingerprint allowlist exists. Default: Zscaler.

.PARAMETER Allowlist
    File of SHA-256 fingerprints to trust (one per line, # comments). Default:
    %LOCALAPPDATA%\ZscalerCaSync\trusted_fingerprints.txt, then %ProgramData%\ZscalerCaSync\trusted_fingerprints.txt.
    With an allowlist the fingerprint is the only test and the user stores are read too.

.PARAMETER TrustSource
    PEM file(s) or folder(s) to read the Zscaler certificates from instead of the Windows certificate stores.
#>
[CmdletBinding()]
param(
    [ValidateSet('Scan', 'Fix', 'Build', 'Env', 'Restore', 'Export', 'Fingerprints', 'Schedule', 'Status')]
    [string]$Mode = 'Scan',

    [string[]]$SearchRoots,
    [switch]$DeepScan,
    [switch]$AllowProjectFiles,
    [switch]$NoJava,
    [switch]$Quiet,

    [string]$ZscalerSubjectPattern = 'Zscaler',
    [string]$Allowlist,
    [string[]]$TrustSource,

    [string]$BackupDir,
    [string]$LogPath,
    [int]$KeepDays = 30,

    [string]$Output,
    [string]$Base,
    [switch]$IncludeSystemRoots,
    [switch]$ApplyEnv,
    [switch]$Write,

    [switch]$List,
    [switch]$Last,
    [string]$Run,
    [string]$File,
    [switch]$DryRun,
    [switch]$Force,

    [switch]$Install,
    [switch]$Remove
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
$script:HomeDir  = if ($env:USERPROFILE) { $env:USERPROFILE } else { $env:HOME }
$script:LocalApp = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $script:HomeDir '.local/share' }
$script:RoamApp  = if ($env:APPDATA) { $env:APPDATA } else { Join-Path $script:HomeDir '.config' }
$script:ProgData = if ($env:ProgramData) { $env:ProgramData } else { '/etc' }
$script:AppDir   = Join-Path $script:LocalApp 'ZscalerCaSync'
if (-not $LogPath)   { $LogPath   = Join-Path $script:AppDir 'zscaler_ca_sync.log' }
if (-not $BackupDir) { $BackupDir = Join-Path $script:AppDir 'Backups' }
$script:StatusPath  = Join-Path $script:AppDir 'status.env'
$script:JournalPath = Join-Path $script:AppDir 'journal.jsonl'
$script:DefaultBundle = Join-Path $script:AppDir 'zscaler-combined-ca.pem'
$script:DefaultExport = Join-Path $script:AppDir 'zscaler-ca.pem'
$script:AllowlistPaths = @((Join-Path $script:AppDir 'trusted_fingerprints.txt'),
                           (Join-Path (Join-Path $script:ProgData 'ZscalerCaSync') 'trusted_fingerprints.txt'))
if ($Allowlist) { $script:AllowlistPaths = @($Allowlist) }
$script:RunId = Get-Date -Format 'yyyyMMdd_HHmmss'
$script:ErrorCount = 0
$script:Sep = [System.IO.Path]::DirectorySeparatorChar

$script:EnvVars  = @('SSL_CERT_FILE', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE', 'PIP_CERT', 'NODE_EXTRA_CA_CERTS',
                     'GIT_SSL_CAINFO', 'AWS_CA_BUNDLE', 'CARGO_HTTP_CAINFO')
$script:ReadVars = $script:EnvVars + @('CERT_PATH', 'npm_config_cafile')
$script:MaxBundleBytes = 5000000
$script:LargeBundle = 50
$script:MaxLogBytes = 1048576

# ---------------------------------------------------------------------------
# Logging, status, files
# ---------------------------------------------------------------------------
function Write-SyncLog {
    param([Parameter(Mandatory)][string]$Message,
          [ValidateSet('INFO', 'WARN', 'CHANGE', 'ERROR')][string]$Level = 'INFO')
    $line = '[{0}] [{1}] [{2}] {3}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $script:RunId, $Level, $Message
    try {
        if (-not (Test-Path -LiteralPath $script:AppDir)) { New-Item -ItemType Directory -Path $script:AppDir -Force | Out-Null }
        $ld = Split-Path -Path $LogPath -Parent
        if ($ld -and -not (Test-Path -LiteralPath $ld)) { New-Item -ItemType Directory -Path $ld -Force | Out-Null }
        [System.IO.File]::AppendAllText($LogPath, $line + "`n", (New-Object System.Text.UTF8Encoding($false)))
    } catch { }
    if ($Quiet) { return }
    switch ($Level) {
        'WARN'   { [Console]::Error.WriteLine($line) }
        'ERROR'  { [Console]::Error.WriteLine($line) }
        'CHANGE' { Write-Host $line -ForegroundColor Green }
        default  { Write-Host $line }
    }
}

function Rotate-Log {
    try {
        if ((Test-Path -LiteralPath $LogPath) -and ((Get-Item -LiteralPath $LogPath).Length -gt $script:MaxLogBytes)) {
            Move-Item -LiteralPath $LogPath -Destination ($LogPath + '.1') -Force
        }
    } catch { }
}

function Get-NowIso { (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }

function Write-Utf8 {
    param([string]$Path, [string]$Text)
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Write-FileAtomic {
    # Temp file in the same folder, then replace. The original is never left half-written.
    param([string]$Path, [string]$Text)
    $dir = Split-Path -Path $Path -Parent
    $tmp = Join-Path $dir ('.zcs.' + [guid]::NewGuid().ToString('N'))
    try {
        Write-Utf8 -Path $tmp -Text $Text
        if (Test-Path -LiteralPath $Path) {
            [System.IO.File]::Replace($tmp, $Path, [NullString]::Value)
        } else {
            [System.IO.File]::Move($tmp, $Path)
        }
    } catch {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
        throw
    }
}

function Write-Status {
    param([hashtable]$Values)
    $cur = @{}
    if (Test-Path -LiteralPath $script:StatusPath) {
        foreach ($l in (Get-Content -LiteralPath $script:StatusPath -ErrorAction SilentlyContinue)) {
            $i = $l.IndexOf('=')
            if ($i -gt 0) { $cur[$l.Substring(0, $i)] = $l.Substring($i + 1) }
        }
    }
    foreach ($k in $Values.Keys) { $cur[$k] = [string]$Values[$k] }
    if (-not (Test-Path -LiteralPath $script:AppDir)) { New-Item -ItemType Directory -Path $script:AppDir -Force | Out-Null }
    $text = (($cur.Keys | Sort-Object | ForEach-Object { '{0}={1}' -f $_, $cur[$_] }) -join "`n") + "`n"
    Write-FileAtomic -Path $script:StatusPath -Text $text
}

function Get-Stamp {
    param([string]$Prefix)
    @{ ($Prefix + '_time') = (Get-NowIso); ($Prefix + '_epoch') = [int][double]::Parse(
        ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()).ToString()); ($Prefix + '_run') = $script:RunId }
}

function Get-FileSha256 {
    param([string]$Path)
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $fs = [System.IO.File]::OpenRead($Path)
        try { return ([BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '') } finally { $fs.Dispose(); $sha.Dispose() }
    } catch { return $null }
}

function Norm { param([string]$P) ($P -replace '\\', '/') }

# ---------------------------------------------------------------------------
# Certificates
# ---------------------------------------------------------------------------
function Get-DerSha256 {
    param([byte[]]$Der)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($sha.ComputeHash($Der)) -replace '-', '') } finally { $sha.Dispose() }
}

function ConvertTo-Pem {
    param([byte[]]$Der)
    $b64 = [Convert]::ToBase64String($Der, [System.Base64FormattingOptions]::InsertLineBreaks)
    $b64 = ($b64 -replace "`r", '')
    "-----BEGIN CERTIFICATE-----`n$b64`n-----END CERTIFICATE-----"
}

function Read-PemCerts {
    # Returns objects: Fp (SHA-256), Der, Cert (X509Certificate2) for every certificate in the text.
    param([string]$Text)
    $out = New-Object System.Collections.ArrayList
    foreach ($m in [regex]::Matches($Text, '-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----', 'Singleline')) {
        $b64 = ($m.Groups[1].Value -replace '\s+', '')
        if (-not $b64) { continue }
        try {
            $der = [Convert]::FromBase64String($b64)
            $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, $der)
            [void]$out.Add([pscustomobject]@{ Fp = (Get-DerSha256 $der); Der = $der; Cert = $cert })
        } catch { }
    }
    $out.ToArray()
}

function Test-CertIsCa {
    # CA:TRUE, or a self-signed v1 root. Fails closed.
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)
    try {
        foreach ($e in $Cert.Extensions) {
            if ($e -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]) {
                return [bool]$e.CertificateAuthority
            }
        }
        return ($Cert.Subject -eq $Cert.Issuer)
    } catch { return $false }
}

function Test-CertExpired {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)
    $Cert.NotAfter.ToUniversalTime() -lt [DateTime]::UtcNow
}

function Get-Allowlist {
    # HashSet of uppercase SHA-256 fingerprints, or $null when no allowlist file exists.
    $set = $null
    foreach ($p in $script:AllowlistPaths) {
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
        if ($null -eq $set) { $set = New-Object 'System.Collections.Generic.HashSet[string]' }
        foreach ($line in (Get-Content -LiteralPath $p -ErrorAction SilentlyContinue)) {
            $tok = ((($line -split '#')[0]).Trim() -split '\s+')[0]
            $hex = ($tok -replace '[^0-9A-Fa-f]', '')
            if ($hex.Length -eq 64) { [void]$set.Add($hex.ToUpper()) }
        }
    }
    , $set
}

function Get-TrustSourceCerts {
    # Candidate certificates and where they came from. System stores are root-controlled; the user stores
    # are only consulted when an allowlist pins the fingerprint.
    param([bool]$IncludeUserStores)
    $out = New-Object System.Collections.ArrayList
    if ($TrustSource) {
        foreach ($s in $TrustSource) {
            $files = @()
            if (Test-Path -LiteralPath $s -PathType Container) {
                $files = @(Get-ChildItem -LiteralPath $s -Recurse -File -ErrorAction SilentlyContinue |
                    Where-Object { $_.Extension -in '.crt', '.pem', '.cer' } | ForEach-Object { $_.FullName })
            } elseif (Test-Path -LiteralPath $s -PathType Leaf) { $files = @($s) }
            foreach ($f in $files) {
                $text = [System.IO.File]::ReadAllText($f)
                if ($text -match 'PRIVATE KEY') { continue }
                foreach ($c in (Read-PemCerts $text)) {
                    [void]$out.Add([pscustomobject]@{ Fp = $c.Fp; Der = $c.Der; Cert = $c.Cert; Source = $f })
                }
            }
        }
        return , $out.ToArray()
    }
    $stores = @(@('LocalMachine', 'Root'), @('LocalMachine', 'CA'))
    if ($IncludeUserStores) { $stores += @(, @('CurrentUser', 'Root')); $stores += @(, @('CurrentUser', 'CA')) }
    foreach ($sp in $stores) {
        try {
            $st = New-Object System.Security.Cryptography.X509Certificates.X509Store ($sp[1], $sp[0])
            $st.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
            foreach ($c in $st.Certificates) {
                [void]$out.Add([pscustomobject]@{ Fp = (Get-DerSha256 $c.RawData); Der = $c.RawData; Cert = $c;
                                                  Source = ('Cert:\{0}\{1}' -f $sp[0], $sp[1]) })
            }
            $st.Close()
        } catch { }
    }
    , $out.ToArray()
}

function Get-ZscalerCerts {
    # Returns @{ Found = ordered dict fp -> obj; Expired = n; Absent = fps; Allowed = bool }
    $allow = Get-Allowlist
    $pat = New-Object System.Text.RegularExpressions.Regex ($ZscalerSubjectPattern, 'IgnoreCase')
    $found = [ordered]@{}; $expired = 0
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($c in (Get-TrustSourceCerts ($null -ne $allow))) {
        if (-not $seen.Add($c.Fp)) { continue }
        if ($null -ne $allow) { if (-not $allow.Contains($c.Fp)) { continue } }
        else {
            if (-not $pat.IsMatch($c.Cert.Subject)) { continue }
            if (-not (Test-CertIsCa $c.Cert)) { continue }
        }
        if (Test-CertExpired $c.Cert) { $expired++; continue }
        $found[$c.Fp] = [pscustomobject]@{ Fp = $c.Fp; Subject = $c.Cert.Subject; Pem = (ConvertTo-Pem $c.Der); Source = $c.Source }
    }
    $absent = @()
    if ($null -ne $allow) { $absent = @($allow | Where-Object { -not $seen.Contains($_) } | Sort-Object) }
    @{ Found = $found; Expired = $expired; Absent = $absent; Allowed = ($null -ne $allow) }
}

# ---------------------------------------------------------------------------
# Safety: where we must not write
# ---------------------------------------------------------------------------
function Get-ProtectedReason {
    param([string]$Path)
    $p = (Norm $Path).ToLower()
    foreach ($m in @('/windowsapps/', '/windows/', '/winsxs/', '/windows.old/', '/$recycle.bin/')) {
        if ($p.Contains($m)) { return "inside protected system/Store-app location '$m'" }
    }
    if ($p -match '\.(app|appx|msix|msi)/') { return 'inside a packaged app' }
    $null
}

$script:InstalledMarkers = @('/site-packages/', '/dist-packages/', '/pyenv-win/versions/', '/miniconda3/', '/miniforge3/',
                             '/anaconda3/', '/pipx/venvs/', '/uv/tools/', '/.gradle/jdks/', '/.jdks/', '/program files/',
                             '/programs/python/', '/scoop/apps/', '/nvm/', '/.rustup/')
$script:DirCache = @{}

function Get-ProjectReason {
    param([string]$Path)
    if ($AllowProjectFiles) { return $null }
    $np = (Norm $Path).ToLower()
    foreach ($m in $script:InstalledMarkers) { if ($np.Contains($m)) { return $null } }
    $homeN = (Norm $script:HomeDir).ToLower().TrimEnd('/')
    $d = Split-Path -Path $Path -Parent
    $chain = @(); $res = $null; $depth = 0
    while ($d -and ((Norm $d).ToLower().StartsWith($homeN + '/')) -and $depth -lt 12) {
        if ($script:DirCache.ContainsKey($d)) { $res = $script:DirCache[$d]; break }
        $chain += $d
        if (Test-Path -LiteralPath (Join-Path $d '.git')) { $res = "inside a git work tree ($d)"; break }
        $names = @(Get-ChildItem -LiteralPath $d -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.Name.ToLower() })
        if ($names | Where-Object { $_ -match '^(dockerfile.*|containerfile.*|\.dockerignore|(docker-)?compose(\.[\w-]+)?\.ya?ml)$' }) {
            $res = "inside a Docker build context ($d)"; break
        }
        $d = Split-Path -Path $d -Parent; $depth++
    }
    foreach ($c in $chain) { $script:DirCache[$c] = $res }
    $res
}

# ---------------------------------------------------------------------------
# Journal and backups
# ---------------------------------------------------------------------------
function Backup-File {
    param([string]$Path)
    $dir = Join-Path $BackupDir $script:RunId
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $dest = Join-Path $dir ((Norm ([System.IO.Path]::GetFullPath($Path))) -replace '[/:\\]', '_')
    Copy-Item -LiteralPath $Path -Destination $dest -Force
    $dest
}

function Add-Journal {
    param([hashtable]$Entry)
    $Entry['id'] = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $Entry['ts'] = Get-NowIso
    $Entry['run'] = $script:RunId
    if (-not (Test-Path -LiteralPath $script:AppDir)) { New-Item -ItemType Directory -Path $script:AppDir -Force | Out-Null }
    [System.IO.File]::AppendAllText($script:JournalPath, (($Entry | ConvertTo-Json -Compress -Depth 5) + "`n"),
        (New-Object System.Text.UTF8Encoding($false)))
    $Entry['id']
}

function Get-JournalEntries {
    $out = @()
    if (Test-Path -LiteralPath $script:JournalPath) {
        foreach ($l in (Get-Content -LiteralPath $script:JournalPath -ErrorAction SilentlyContinue)) {
            if ($l.Trim()) { try { $out += ,(ConvertFrom-Json $l) } catch { } }
        }
    }
    , $out
}

function Get-LiveChanges {
    param($Entries)
    $restored = @{}
    foreach ($e in $Entries) { if ($e.action -eq 'restore') { $restored[[string]$e.restores] = $true } }
    @($Entries | Where-Object { $_.action -in 'append-certs', 'java-import', 'env-var' -and -not $restored.ContainsKey([string]$_.id) })
}

# ---------------------------------------------------------------------------
# Finding the bundles the developer already uses
# ---------------------------------------------------------------------------
function Add-BundlePath {
    param($List, [string]$Tag, [string]$Name, [string]$Raw)
    $v = [Environment]::ExpandEnvironmentVariables($Raw.Trim())
    $m = [regex]::Match($v, '^("[^"]*"|''[^'']*''|[^;\s]*)')
    if ($m.Success) { $v = $m.Groups[1].Value }
    $v = $v.Trim().Trim('"').Trim("'")
    if ($v.StartsWith('~/') -or $v.StartsWith('~\')) { $v = Join-Path $script:HomeDir $v.Substring(2) }
    if (-not $v) { return }
    Write-SyncLog -Message "[$Tag] $Name = '$v'"
    if (Test-Path -LiteralPath $v -PathType Leaf) { [void]$List.Add((Resolve-Path -LiteralPath $v).Path) }
    else { Write-SyncLog -Message "[$Tag] $Name points to a missing or non-file path: '$v'" -Level 'WARN' }
}

function Get-GitGlobal {
    param([string]$Key)
    try {
        if (-not (Get-Command git -ErrorAction SilentlyContinue)) { return '' }
        $r = & git config --global --get $Key 2>$null
        if ($LASTEXITCODE -eq 0 -and $r) { return ([string]$r).Trim() }
    } catch { }
    ''
}

function Get-PipConfPaths {
    @((Join-Path $script:RoamApp 'pip\pip.ini'), (Join-Path $script:HomeDir 'pip\pip.ini'),
      (Join-Path $script:HomeDir '.config/pip/pip.conf'), (Join-Path $script:ProgData 'pip\pip.ini'))
}

function Get-UserBundles {
    $list = New-Object 'System.Collections.Generic.List[string]'
    foreach ($name in $script:ReadVars) {
        foreach ($scope in 'Process', 'User', 'Machine') {
            $val = $null
            try { $val = [Environment]::GetEnvironmentVariable($name, $scope) } catch { }
            if ($val) { Add-BundlePath $list "ENV $scope" $name $val }
        }
    }
    $npmrc = Join-Path $script:HomeDir '.npmrc'
    if (Test-Path -LiteralPath $npmrc) {
        foreach ($l in (Get-Content -LiteralPath $npmrc -ErrorAction SilentlyContinue)) {
            if ($l -match '^\s*cafile\s*=\s*(.+)$') { Add-BundlePath $list 'NPMRC' 'cafile' $Matches[1] }
        }
    }
    foreach ($cr in '.curlrc', '_curlrc') {
        $p = Join-Path $script:HomeDir $cr
        if (Test-Path -LiteralPath $p) {
            foreach ($l in (Get-Content -LiteralPath $p -ErrorAction SilentlyContinue)) {
                if ($l -match '^\s*(--?)?cacert[\s=]+"?([^"]+)"?\s*$') { Add-BundlePath $list 'CURLRC' 'cacert' $Matches[2] }
            }
        }
    }
    $g = Get-GitGlobal 'http.sslCAInfo'
    if ($g) { Add-BundlePath $list 'GITCONFIG' 'http.sslCAInfo' $g }
    foreach ($pc in (Get-PipConfPaths)) {
        if (Test-Path -LiteralPath $pc) {
            foreach ($l in (Get-Content -LiteralPath $pc -ErrorAction SilentlyContinue)) {
                if ($l -match '^\s*cert\s*=\s*(.+)$') { Add-BundlePath $list 'PIPCONF' 'cert' $Matches[1] }
            }
        }
    }
    , @($list)
}

function Find-Globs {
    param([string[]]$Patterns)
    $out = @()
    foreach ($pt in $Patterns) {
        $out += @(Get-ChildItem -Path $pt -File -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    }
    $out
}

function Get-KnownBundles {
    $h = $script:HomeDir; $l = $script:LocalApp; $r = $script:RoamApp
    $pf = $env:ProgramFiles; $pf86 = ${env:ProgramFiles(x86)}
    $sp = 'Lib\site-packages\certifi\cacert.pem'
    $pats = @(
        (Join-Path $h "*\.venv\$sp"), (Join-Path $h "*\venv\$sp"), (Join-Path $h "*\*\.venv\$sp"), (Join-Path $h ".venv\$sp"),
        (Join-Path $l "Programs\Python\Python*\$sp"), (Join-Path $r "Python\Python*\site-packages\certifi\cacert.pem"),
        (Join-Path $h ".pyenv\pyenv-win\versions\*\$sp"),
        (Join-Path $h "miniconda3\$sp"), (Join-Path $h "miniconda3\envs\*\$sp"), (Join-Path $h "miniconda3\Library\ssl\cacert.pem"),
        (Join-Path $h "anaconda3\$sp"), (Join-Path $h "anaconda3\envs\*\$sp"), (Join-Path $h "anaconda3\Library\ssl\cacert.pem"),
        (Join-Path $h "miniforge3\$sp"), (Join-Path $h "miniforge3\envs\*\$sp"),
        (Join-Path $h "pipx\venvs\*\$sp"), (Join-Path $h ".local\pipx\venvs\*\$sp"),
        (Join-Path $r "uv\tools\*\$sp"), (Join-Path $l "uv\tools\*\$sp"), (Join-Path $l "pipx\pipx\venvs\*\$sp")
    )
    if ($pf)   { $pats += (Join-Path $pf 'Git\mingw64\etc\ssl\certs\ca-bundle.crt'); $pats += (Join-Path $pf 'Git\mingw64\ssl\certs\ca-bundle.crt') }
    if ($pf86) { $pats += (Join-Path $pf86 'Git\mingw64\etc\ssl\certs\ca-bundle.crt') }
    $pats += (Join-Path $l 'Programs\Git\mingw64\etc\ssl\certs\ca-bundle.crt')
    Find-Globs $pats
}

function Find-DeepBundles {
    param([string[]]$Roots)
    $names = @('cacert.pem', 'ca-bundle.crt', 'ca-bundle.pem', 'curl-ca-bundle.crt', 'ca-certificates.crt', 'cert.pem')
    $skip = '[\\/](\.git|__pycache__|node_modules|\$Recycle\.Bin|AppData[\\/]Local[\\/]Temp)([\\/]|$)'
    $out = @()
    foreach ($root in $Roots) {
        if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }
        $out += @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object {
            $_.FullName -notmatch $skip -and $_.FullName -notlike "$BackupDir*" -and ($names -contains $_.Name)
        } | ForEach-Object { $_.FullName })
    }
    $out
}

# ---------------------------------------------------------------------------
# Java truststores
# ---------------------------------------------------------------------------
function Get-JavaTruststores {
    $homes = @()
    if ($env:JAVA_HOME) { $homes += $env:JAVA_HOME }
    if ($env:ZCS_JAVA_HOMES) { $homes += ($env:ZCS_JAVA_HOMES -split [regex]::Escape([string][System.IO.Path]::PathSeparator)) }
    $pats = @()
    foreach ($pf in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if ($pf) { foreach ($v in 'Java\*', 'Eclipse Adoptium\*', 'Microsoft\jdk*', 'Amazon Corretto\*', 'Zulu\*', 'BellSoft\*', 'Semeru\*', 'OpenJDK\*') { $pats += (Join-Path $pf $v) } }
    }
    foreach ($v in '.jdks\*', '.gradle\jdks\*', 'scoop\apps\*jdk*\current', '.sdkman\candidates\java\*') { $pats += (Join-Path $script:HomeDir $v) }
    foreach ($pt in $pats) { $homes += @(Get-Item -Path $pt -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) }
    $seen = @{}; $out = @()
    foreach ($h in $homes) {
        foreach ($rel in @('lib\security\cacerts', 'jre\lib\security\cacerts')) {
            $ks = Join-Path $h $rel
            if (-not (Test-Path -LiteralPath $ks -PathType Leaf)) { continue }
            $real = [System.IO.Path]::GetFullPath($ks)
            if (-not $seen.ContainsKey($real)) {
                $seen[$real] = $true
                $kt = $null
                foreach ($k in 'bin\keytool.exe', 'bin\keytool', 'jre\bin\keytool.exe') {
                    $kp = Join-Path $h $k; if (Test-Path -LiteralPath $kp -PathType Leaf) { $kt = $kp; break }
                }
                if (-not $kt) { $c = Get-Command keytool -ErrorAction SilentlyContinue; if ($c) { $kt = $c.Source } }
                $out += [pscustomobject]@{ Home = $h; Keystore = $real; Keytool = $kt }
            }
            break
        }
    }
    , $out
}

function Get-KeystoreFps {
    param([string]$Keytool, [string]$Keystore, [string]$Pass)
    try {
        $o = & $Keytool -list -rfc -keystore $Keystore -storepass $Pass 2>&1
        if ($LASTEXITCODE -ne 0) { return @{ Ok = $false; Err = ((($o | Out-String).Trim()) -replace '\s+', ' ') } }
        $set = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($c in (Read-PemCerts ($o | Out-String))) { [void]$set.Add($c.Fp) }
        @{ Ok = $true; Set = $set }
    } catch { @{ Ok = $false; Err = $_.Exception.Message } }
}

function Invoke-JavaSync {
    param($Found, [bool]$Fix)
    $pw = if ($env:ZCS_JAVA_STOREPASS) { $env:ZCS_JAVA_STOREPASS } else { 'changeit' }
    $missingN = 0; $updatedN = 0
    foreach ($j in (Get-JavaTruststores)) {
        $ks = $j.Keystore
        $why = Get-ProtectedReason $ks
        if ($why) { Write-SyncLog "[SKIP] Not touching Java truststore ${why}: $ks"; continue }
        if (-not $j.Keytool) { Write-SyncLog "[JAVA-SKIP] No keytool found for $($j.Home); truststore left unchanged: $ks" -Level 'WARN'; continue }
        $have = Get-KeystoreFps $j.Keytool $ks $pw
        if (-not $have.Ok) { Write-SyncLog "[JAVA-SKIP] Cannot read truststore (custom password?): $ks ($($have.Err))" -Level 'WARN'; continue }
        $missing = @($Found.Values | Where-Object { -not $have.Set.Contains($_.Fp) })
        if ($missing.Count -eq 0) { Write-SyncLog "[OK] Java truststore already contains Zscaler chain: $ks"; continue }
        $missingN++
        Write-SyncLog "[MISSING $($missing.Count)] Java truststore $ks (SHA256: $(($missing | ForEach-Object { $_.Fp }) -join ', '))" -Level 'WARN'
        if (-not $Fix) { continue }
        $tmpdir = Join-Path (Split-Path -Path $ks -Parent) ('.zcs.' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        try {
            New-Item -ItemType Directory -Path $tmpdir -ErrorAction Stop | Out-Null
        } catch [System.UnauthorizedAccessException] {
            Write-SyncLog "[NO-WRITE] Java truststore not writable by this user (needs admin rights), left unchanged: $ks" -Level 'WARN'; continue
        } catch {
            Write-SyncLog "[NO-WRITE] Java truststore folder not writable ($($_.Exception.Message)), left unchanged: $ks" -Level 'WARN'; continue
        }
        try {
            $before = Get-FileSha256 $ks
            $backup = Backup-File $ks
            $tmpKs = Join-Path $tmpdir 'cacerts'
            Copy-Item -LiteralPath $ks -Destination $tmpKs
            foreach ($m in $missing) {
                $pem = Join-Path $tmpdir ($m.Fp.Substring(0, 16) + '.pem')
                Write-Utf8 $pem ($m.Pem + "`n")
                $o = & $j.Keytool -importcert -noprompt -trustcacerts -alias ('zscaler-' + $m.Fp.Substring(0, 12).ToLower()) -file $pem -keystore $tmpKs -storepass $pw 2>&1
                if ($LASTEXITCODE -ne 0) { throw ('keytool import failed: ' + (($o | Out-String).Trim() -replace '\s+', ' ')) }
            }
            $chk = Get-KeystoreFps $j.Keytool $tmpKs $pw
            if (-not $chk.Ok -or @($missing | Where-Object { -not $chk.Set.Contains($_.Fp) }).Count -gt 0) { throw 'verification of the updated truststore failed' }
            [System.IO.File]::Copy($tmpKs, $ks, $true)
            [void](Add-Journal @{ action = 'java-import'; path = $ks; backup = $backup; sha_before = $before
                                  sha_after = (Get-FileSha256 $ks); certs = @($missing | ForEach-Object { $_.Fp }) })
            $updatedN++
            Write-SyncLog "[FIXED] Backed up to '$backup' and imported $($missing.Count) cert(s) into Java truststore '$ks'" -Level 'CHANGE'
        } catch [System.UnauthorizedAccessException] {
            Write-SyncLog "[NO-WRITE] Java truststore not writable by this user (needs admin rights), left unchanged: $ks" -Level 'WARN'
        } catch {
            Write-SyncLog "Could not fix Java truststore '$ks': $($_.Exception.Message)" -Level 'ERROR'; $script:ErrorCount++
        } finally { Remove-Item -LiteralPath $tmpdir -Recurse -Force -ErrorAction SilentlyContinue }
    }
    @{ Missing = $missingN; Updated = $updatedN }
}

# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------
function Invoke-Sync {
    param([bool]$Fix)
    Rotate-Log
    $modeName = if ($Fix) { 'fix' } else { 'scan' }
    Write-SyncLog "Starting Zscaler CA bundle sync in [$modeName] mode (run $($script:RunId))."
    $z = Get-ZscalerCerts
    if ($z.Allowed) { Write-SyncLog 'Trust anchor: fingerprint allowlist.' }
    else { Write-SyncLog "No fingerprint allowlist: trusting machine-store certificates whose subject matches '$ZscalerSubjectPattern'. Run -Mode Fingerprints to create one." -Level 'WARN' }
    if ($z.Absent.Count -gt 0) { Write-SyncLog "$($z.Absent.Count) allowlisted fingerprint(s) not found in the certificate stores: $($z.Absent -join ', ')" -Level 'WARN' }
    if ($z.Expired -gt 0) { Write-SyncLog "Ignored $($z.Expired) expired Zscaler certificate(s)." -Level 'WARN' }
    if ($z.Found.Count -eq 0) {
        Write-SyncLog ('No valid Zscaler certificates found' + $(if ($z.Allowed) { ' matching the fingerprint allowlist.' } else { " matching '$ZscalerSubjectPattern' in LocalMachine stores." })) -Level 'ERROR'
        Write-Status (@{ sync_result = 'NO_ZSCALER_CERT'; sync_mode = $modeName } + (Get-Stamp 'sync'))
        return 1
    }
    Write-SyncLog "Found $($z.Found.Count) Zscaler certificate(s):"
    foreach ($c in $z.Found.Values) { Write-SyncLog "  - [$($c.Fp)] $($c.Subject) (from $($c.Source))" }

    $cand = @()
    $user = Get-UserBundles
    $known = @(Get-KnownBundles)
    $cand += $user; $cand += $known
    Write-SyncLog "Candidates: $($user.Count) configured, $($known.Count) in known locations (before de-duplication)."
    if ($DeepScan -or $SearchRoots) {
        $roots = if ($SearchRoots) { $SearchRoots } else { @($script:HomeDir) }
        Write-SyncLog "Deep scan of: $($roots -join ', ')"
        $cand += @(Find-DeepBundles $roots)
    }

    $paths = New-Object 'System.Collections.Generic.SortedSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($p in $cand) {
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
        $rp = (Resolve-Path -LiteralPath $p).ProviderPath
        if ($paths.Contains($rp)) { continue }
        $why = Get-ProtectedReason $rp
        if ($why) { Write-SyncLog "[SKIP] Not touching file ${why}: $rp"; continue }
        $why = Get-ProjectReason $rp
        if ($why) { Write-SyncLog "[SKIP] Project file $why; not modified (use -AllowProjectFiles to override): $rp"; continue }
        [void]$paths.Add($rp)
    }
    Write-SyncLog "Discovered $($paths.Count) unique candidate file(s)."

    $missingN = 0; $updatedN = 0
    foreach ($bp in $paths) {
        try {
            if ((Get-Item -LiteralPath $bp).Length -gt $script:MaxBundleBytes) { Write-SyncLog "[SKIP] Too large to be a CA bundle: $bp"; continue }
            $content = [System.IO.File]::ReadAllText($bp)
        } catch { Write-SyncLog "Failed reading '$bp': $($_.Exception.Message)" -Level 'ERROR'; $script:ErrorCount++; continue }
        $parsed = @(Read-PemCerts $content)
        if ($parsed.Count -eq 0) { Write-SyncLog "[SKIP] No PEM certificates: $bp"; continue }
        if ($content -match 'PRIVATE KEY') { Write-SyncLog "[SKIP] Contains a private key (client identity, not a trust bundle): $bp"; continue }
        if ($parsed.Count -lt $script:LargeBundle) {
            $leaf = @($parsed | Where-Object { -not (Test-CertIsCa $_.Cert) }).Count
            if ($leaf -gt 0) { Write-SyncLog "[SKIP] Contains $leaf non-CA (leaf) cert(s); not a trust bundle: $bp"; continue }
        }
        $have = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($c in $parsed) { [void]$have.Add($c.Fp) }
        $missing = @($z.Found.Values | Where-Object { -not $have.Contains($_.Fp) })
        if ($missing.Count -eq 0) { Write-SyncLog "[OK] Already contains Zscaler chain: $bp"; continue }
        $missingN++
        Write-SyncLog "[MISSING $($missing.Count)] $bp (SHA256: $(($missing | ForEach-Object { $_.Fp }) -join ', '))" -Level 'WARN'
        if (-not $Fix) { continue }
        try {
            $before = Get-FileSha256 $bp
            $backup = Backup-File $bp
            $add = New-Object System.Text.StringBuilder
            if (-not $content.EndsWith("`n")) { [void]$add.Append("`n") }
            foreach ($m in $missing) { [void]$add.Append("# Added by ZscalerCaSync ($($script:RunId)): $($m.Subject) [$($m.Fp)]`n$($m.Pem)`n") }
            Write-FileAtomic -Path $bp -Text ($content + $add.ToString())
            $updatedN++
            [void](Add-Journal @{ action = 'append-certs'; path = $bp; backup = $backup; sha_before = $before
                                  sha_after = (Get-FileSha256 $bp); certs = @($missing | ForEach-Object { $_.Fp }) })
            Write-SyncLog "[FIXED] Backed up to '$backup' and appended $($missing.Count) cert(s) to '$bp'" -Level 'CHANGE'
        } catch [System.UnauthorizedAccessException] {
            Write-SyncLog "[NO-WRITE] Not writable by this user (needs admin rights), left unchanged: $bp" -Level 'WARN'
        } catch {
            Write-SyncLog "Could not fix '$bp': $($_.Exception.Message)" -Level 'ERROR'; $script:ErrorCount++
        }
    }
    if (-not $NoJava) {
        $j = Invoke-JavaSync $z.Found $Fix
        $missingN += $j.Missing; $updatedN += $j.Updated
    }
    $unresolved = $missingN - $updatedN
    $res = if ($script:ErrorCount -gt 0) { "ERRORS:$($script:ErrorCount)" } elseif ($unresolved -gt 0) { "MISSING:$unresolved" } else { 'OK' }
    Write-Status (@{ sync_result = $res; sync_mode = $modeName; sync_missing = $missingN; sync_updated = $updatedN
                     sync_errors = $script:ErrorCount } + (Get-Stamp 'sync'))
    if ($Fix) { Remove-OldBackups }
    Write-SyncLog "Summary -> Mode: $modeName | Bundles with missing certs: $missingN | Bundles updated: $updatedN | Log: $LogPath"
    if ($script:ErrorCount -gt 0) { return 4 }
    0
}

function Remove-OldBackups {
    # Delete old backup runs, but never the backup of a file that is still in its changed state.
    $latest = @{}
    foreach ($e in (Get-LiveChanges (Get-JournalEntries))) { if ($e.path) { $latest[[string]$e.path] = $e } }
    $protect = @{}
    foreach ($e in $latest.Values) {
        if ($e.backup -and $e.action -ne 'env-var' -and (Get-FileSha256 $e.path) -eq $e.sha_after) { $protect[(Split-Path -Path $e.backup -Parent)] = $true }
    }
    if (-not (Test-Path -LiteralPath $BackupDir)) { return }
    $cutoff = (Get-Date).AddDays(-$KeepDays); $removed = 0
    foreach ($d in (Get-ChildItem -LiteralPath $BackupDir -Directory -ErrorAction SilentlyContinue)) {
        if ($d.LastWriteTime -lt $cutoff -and -not $protect.ContainsKey($d.FullName)) {
            Remove-Item -LiteralPath $d.FullName -Recurse -Force -ErrorAction SilentlyContinue; $removed++
        }
    }
    if ($removed -gt 0) { Write-SyncLog "Pruned $removed backup run(s) older than $KeepDays days ($($protect.Count) kept: only backup of a changed file)." }
}

function Invoke-Build {
    Rotate-Log
    $out = if ($Output) { $Output } else { $script:DefaultBundle }
    $z = Get-ZscalerCerts
    if ($z.Expired -gt 0) { Write-SyncLog "build: ignored $($z.Expired) expired certificate(s)." }
    if ($z.Absent.Count -gt 0) { Write-SyncLog "build: $($z.Absent.Count) allowlisted fingerprint(s) not found: $($z.Absent -join ', ')" -Level 'WARN' }
    if (-not $z.Allowed) { Write-SyncLog "build: no fingerprint allowlist; trusting machine-store certs whose subject matches '$ZscalerSubjectPattern'. Run -Mode Fingerprints -Write to pin them." }
    if ($z.Found.Count -eq 0) {
        Write-SyncLog 'build: no valid Zscaler certificates found; bundle NOT written. Is Zscaler Client Connector installed?' -Level 'ERROR'
        Write-SyncLog 'build failed (exit 2); existing bundle, if any, left untouched.' -Level 'ERROR'
        Write-Status (@{ build_result = 'NO_ZSCALER_CERT'; build_exit = 2 } + (Get-Stamp 'build'))
        return 2
    }
    # Base bundle: -Base, else Git for Windows / certifi (Mozilla roots), else the Windows Root store
    $baseFile = $null
    if ($Base) { if (Test-Path -LiteralPath $Base -PathType Leaf) { $baseFile = $Base } }
    else { $baseFile = @(Get-KnownBundles | Where-Object { $_ -match 'ca-bundle\.crt$|cacert\.pem$' } | Select-Object -First 1)[0] }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $merged = New-Object System.Collections.ArrayList
    $baseDesc = 'Windows Root store'
    if ($baseFile) {
        $baseDesc = $baseFile
        foreach ($c in (Read-PemCerts ([System.IO.File]::ReadAllText($baseFile)))) {
            if ($seen.Add($c.Fp)) { [void]$merged.Add((ConvertTo-Pem $c.Der)) }
        }
    }
    if (-not $baseFile -or $IncludeSystemRoots) {
        $sys = 0
        foreach ($c in (Get-TrustSourceCerts $false)) {
            if ($c.Source -notlike '*Root*' -and $c.Source -notlike '*LocalMachine*') { continue }
            if (-not (Test-CertIsCa $c.Cert) -or (Test-CertExpired $c.Cert)) { continue }
            if ($seen.Add($c.Fp)) { [void]$merged.Add("# From the Windows certificate store [$($c.Fp)]`n" + (ConvertTo-Pem $c.Der)); $sys++ }
        }
        Write-SyncLog "build: Merged $sys CA(s) from the Windows certificate store."
    }
    $added = 0
    foreach ($c in $z.Found.Values) {
        if ($seen.Add($c.Fp)) { [void]$merged.Add("# Zscaler cert: $($c.Subject) [$($c.Fp)]`n$($c.Pem)"); $added++; Write-SyncLog "build: Added Zscaler cert: $($c.Subject) [$($c.Fp)]" }
    }
    $userAdded = 0
    $outFull = [System.IO.Path]::GetFullPath($out)
    foreach ($p in ((Get-UserBundles) | ForEach-Object { $_ } | Sort-Object -Unique)) {
        if (([System.IO.Path]::GetFullPath($p)) -eq $outFull) { continue }
        try {
            if ((Get-Item -LiteralPath $p).Length -gt $script:MaxBundleBytes) { continue }
            $text = [System.IO.File]::ReadAllText($p)
        } catch { continue }
        if ($text -match 'PRIVATE KEY') { continue }
        $parsed = @(Read-PemCerts $text); $small = $parsed.Count -lt $script:LargeBundle; $n = 0
        foreach ($c in $parsed) {
            if ($seen.Contains($c.Fp)) { continue }
            if ($small -and (-not (Test-CertIsCa $c.Cert) -or (Test-CertExpired $c.Cert))) { continue }
            [void]$seen.Add($c.Fp)
            $hdr = if ($n -eq 0) { "# Merged from your bundle $p`n" } else { '' }
            [void]$merged.Add($hdr + (ConvertTo-Pem $c.Der)); $n++
        }
        if ($n -gt 0) { $userAdded += $n; Write-SyncLog "build: Merged $n CA cert(s) from your bundle $p" }
    }
    $od = Split-Path -Path $outFull -Parent
    if (-not (Test-Path -LiteralPath $od)) { New-Item -ItemType Directory -Path $od -Force | Out-Null }
    Write-FileAtomic -Path $outFull -Text (($merged -join "`n") + "`n")
    Write-SyncLog "build: Wrote $($merged.Count) cert(s) to $outFull ($added Zscaler, $userAdded from your bundles; base: $baseDesc)"
    Write-Status (@{ build_result = 'OK'; build_exit = 0 } + (Get-Stamp 'build'))
    if ($ApplyEnv) { return (Invoke-Env $outFull $true) }
    0
}

function Invoke-Export {
    $z = Get-ZscalerCerts
    if ($z.Found.Count -eq 0) { [Console]::Error.WriteLine('Error: no valid Zscaler certificates found.'); return 2 }
    $out = if ($Output) { $Output } else { $script:DefaultExport }
    $od = Split-Path -Path ([System.IO.Path]::GetFullPath($out)) -Parent
    if (-not (Test-Path -LiteralPath $od)) { New-Item -ItemType Directory -Path $od -Force | Out-Null }
    Write-FileAtomic -Path ([System.IO.Path]::GetFullPath($out)) -Text ((($z.Found.Values | ForEach-Object { $_.Pem }) -join "`n") + "`n")
    Write-Host "Wrote $($z.Found.Count) Zscaler certificate(s) to $out"
    Write-Host 'Use in a container (Docker Desktop with WSL2/Linux containers):'
    Write-Host "  docker run -v `"${out}:/usr/local/share/ca-certificates/zscaler.crt:ro`" IMAGE sh -c `"update-ca-certificates && ...`""
    Write-Host '  Dockerfile: COPY zscaler-ca.pem /usr/local/share/ca-certificates/zscaler.crt  &&  RUN update-ca-certificates'
    0
}

function Invoke-Fingerprints {
    $pat = New-Object System.Text.RegularExpressions.Regex ($ZscalerSubjectPattern, 'IgnoreCase')
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $lines = @()
    foreach ($c in (Get-TrustSourceCerts $true)) {
        if (-not $seen.Add($c.Fp)) { continue }
        if (-not $pat.IsMatch($c.Cert.Subject)) { continue }
        $exp = Test-CertExpired $c.Cert
        if ($Write -and $exp) { continue }
        $lines += ('{0}  # {1} [{2}]{3}' -f $c.Fp, ($c.Cert.Subject -replace '\s+', ' '), $c.Source, $(if ($exp) { ' [EXPIRED]' } else { '' }))
    }
    $text = "# Review each certificate against the Zscaler admin portal, then keep the ones you trust.`n" + (($lines -join "`n") + "`n")
    if ($Write) {
        $target = $script:AllowlistPaths[0]
        if (Test-Path -LiteralPath $target) { [Console]::Error.WriteLine("Refusing to overwrite existing $target"); return 1 }
        $td = Split-Path -Path $target -Parent
        if (-not (Test-Path -LiteralPath $td)) { New-Item -ItemType Directory -Path $td -Force | Out-Null }
        Write-FileAtomic -Path $target -Text $text
        Write-Host "Wrote $target; review it."
    }
    Write-Host $text -NoNewline
    0
}

function Test-EnvConflict {
    param([string]$Var)
    switch ($Var) {
        'CURL_CA_BUNDLE' {
            foreach ($cr in '.curlrc', '_curlrc') {
                $p = Join-Path $script:HomeDir $cr
                if ((Test-Path -LiteralPath $p) -and (Select-String -LiteralPath $p -Pattern '^\s*(--?)?cacert' -Quiet)) { return "~/$cr sets cacert" }
            }
        }
        'GIT_SSL_CAINFO' { if (Get-GitGlobal 'http.sslCAInfo') { return 'git config http.sslCAInfo is set' } }
        'PIP_CERT' {
            foreach ($pc in (Get-PipConfPaths)) {
                if ((Test-Path -LiteralPath $pc) -and (Select-String -LiteralPath $pc -Pattern '^\s*cert\s*=' -Quiet)) { return 'pip config sets cert' }
            }
        }
    }
    ''
}

function Invoke-Env {
    param([string]$BundlePath, [bool]$DoWrite)
    if (-not $BundlePath) { $BundlePath = $script:DefaultBundle }
    if (-not (Test-Path -LiteralPath $BundlePath -PathType Leaf)) {
        Write-SyncLog "env: bundle '$BundlePath' does not exist; nothing set. Run -Mode Build first." -Level 'WARN'; return 1
    }
    $n = 0
    foreach ($v in $script:EnvVars) {
        $why = Test-EnvConflict $v
        if ($why) { Write-SyncLog "env: $v not set: $why"; continue }
        $existing = $null
        foreach ($scope in 'Process', 'User', 'Machine') {
            $x = [Environment]::GetEnvironmentVariable($v, $scope)
            if ($x) { $existing = "$scope=$x"; break }
        }
        if ($existing) { Write-SyncLog "env: $v already set ($existing); left alone."; continue }
        if (-not $DoWrite) { Write-Host "[Environment]::SetEnvironmentVariable('$v', '$BundlePath', 'User')"; continue }
        [Environment]::SetEnvironmentVariable($v, $BundlePath, 'User')
        [void](Add-Journal @{ action = 'env-var'; name = $v; value = $BundlePath; path = "env:$v" })
        Write-SyncLog "env: Set $v for the current user (undo with -Mode Restore -Last). New processes pick it up." -Level 'CHANGE'
        $n++
    }
    0
}

function Invoke-Restore {
    $entries = Get-JournalEntries
    $changes = @(Get-LiveChanges $entries)
    if ($List) {
        if ($changes.Count -eq 0) { Write-Host 'Nothing to restore: no recorded changes.' }
        foreach ($g in ($changes | Group-Object run)) {
            Write-Host "Run $($g.Name) ($($g.Group[0].ts)): $($g.Count) change(s)"
            foreach ($e in $g.Group) { Write-Host ('    {0,-13} {1}' -f $e.action, $e.path) }
        }
        return 0
    }
    $sel = @()
    if ($Run) { $sel = @($changes | Where-Object { $_.run -eq $Run }) }
    elseif ($Last) { if ($changes.Count -gt 0) { $lr = $changes[-1].run; $sel = @($changes | Where-Object { $_.run -eq $lr }) } }
    elseif ($File) {
        $real = [System.IO.Path]::GetFullPath($File)
        $m = @($changes | Where-Object { $_.path -eq $real }); if ($m.Count -gt 0) { $sel = @($m[-1]) }
    } else { [Console]::Error.WriteLine('Restore needs -List, -Last, -Run ID or -File PATH'); return 1 }
    if ($sel.Count -eq 0) { [Console]::Error.WriteLine("No matching recorded change to restore (see -Mode Restore -List)."); return 1 }
    $failed = 0
    [array]::Reverse($sel)
    foreach ($e in $sel) {
        if ($e.action -eq 'env-var') {
            $cur = [Environment]::GetEnvironmentVariable([string]$e.name, 'User')
            if ($cur -ne $e.value -and -not $Force) { Write-SyncLog "[SKIP] $($e.name) was changed after run $($e.run); use -Force to remove anyway." -Level 'WARN'; $failed++; continue }
            if ($DryRun) { Write-SyncLog "[DRY-RUN] Would remove user environment variable $($e.name)"; continue }
            [Environment]::SetEnvironmentVariable([string]$e.name, $null, 'User')
            [void](Add-Journal @{ action = 'restore'; restores = $e.id; path = $e.path })
            Write-SyncLog "[RESTORED] Removed user environment variable $($e.name) (undid env-var from run $($e.run))" -Level 'CHANGE'
            continue
        }
        $path = [string]$e.path; $cur = Get-FileSha256 $path
        if ($cur -ne $e.sha_after -and -not $Force) { Write-SyncLog "[SKIP] $path changed after run $($e.run) (probably replaced by an update). Use -Force to overwrite anyway." -Level 'WARN'; $failed++; continue }
        $backup = [string]$e.backup
        if (-not $backup -or -not (Test-Path -LiteralPath $backup) -or ((Get-FileSha256 $backup) -ne $e.sha_before -and -not $Force)) {
            Write-SyncLog "Backup missing or altered, not restoring ${path}: $backup" -Level 'ERROR'; $failed++; continue
        }
        if ($DryRun) { Write-SyncLog "[DRY-RUN] Would restore $path from $backup"; continue }
        try {
            $text = [System.IO.File]::ReadAllBytes($backup)
            $tmp = Join-Path (Split-Path -Path $path -Parent) ('.zcs.' + [guid]::NewGuid().ToString('N'))
            [System.IO.File]::WriteAllBytes($tmp, $text)
            [System.IO.File]::Replace($tmp, $path, [NullString]::Value)
            [void](Add-Journal @{ action = 'restore'; restores = $e.id; path = $path; sha_before = $cur; sha_after = (Get-FileSha256 $path) })
            Write-SyncLog "[RESTORED] $path (undid $($e.action) from run $($e.run))" -Level 'CHANGE'
        } catch { Write-SyncLog "Could not restore ${path}: $($_.Exception.Message)" -Level 'ERROR'; $failed++ }
    }
    if ($failed -gt 0) { return 4 }
    0
}

function Invoke-Schedule {
    $self = $MyInvocation.ScriptName; if (-not $self) { $self = $PSCommandPath }
    $psExe = if (Get-Command powershell.exe -ErrorAction SilentlyContinue) { 'powershell.exe' } else { 'pwsh' }
    $cmd = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command `"& '$self' -Mode Build -Quiet; & '$self' -Mode Fix -Quiet`""
    if ($Remove) {
        try { Unregister-ScheduledTask -TaskName 'ZscalerCaSync' -Confirm:$false -ErrorAction Stop; Write-Host 'Scheduled task removed.' }
        catch { [Console]::Error.WriteLine("Could not remove the task: $($_.Exception.Message)"); return 1 }
        return 0
    }
    if (-not $Install) {
        Write-Host "Task 'ZscalerCaSync' (current user, at logon and daily at 12:00):"
        Write-Host "  $psExe $cmd"
        Write-Host 'Install with: -Mode Schedule -Install'
        return 0
    }
    try {
        $action = New-ScheduledTaskAction -Execute $psExe -Argument $cmd
        $triggers = @((New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"), (New-ScheduledTaskTrigger -Daily -At '12:00'))
        $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
        Register-ScheduledTask -TaskName 'ZscalerCaSync' -Action $action -Trigger $triggers -Settings $settings -Force -ErrorAction Stop | Out-Null
        Write-Host 'Scheduled task installed (runs as you, at logon and daily).'
    } catch { [Console]::Error.WriteLine("Could not register the scheduled task: $($_.Exception.Message)"); return 1 }
    0
}

function Invoke-Status {
    if (Test-Path -LiteralPath $script:StatusPath) { Write-Host (Get-Content -LiteralPath $script:StatusPath -Raw) -NoNewline }
    else { Write-Host 'No status yet (the tool has not run).' }
    0
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
$rc = 1
try {
    if (-not (Test-Path -LiteralPath $script:AppDir)) { New-Item -ItemType Directory -Path $script:AppDir -Force | Out-Null }
    switch ($Mode) {
        'Scan'         { $rc = Invoke-Sync $false }
        'Fix'          { $rc = Invoke-Sync $true }
        'Build'        { $rc = Invoke-Build }
        'Env'          { $rc = Invoke-Env $Output $Write.IsPresent }
        'Restore'      { $rc = Invoke-Restore }
        'Export'       { $rc = Invoke-Export }
        'Fingerprints' { $rc = Invoke-Fingerprints }
        'Schedule'     { $rc = Invoke-Schedule }
        'Status'       { $rc = Invoke-Status }
    }
} catch {
    Write-SyncLog "Unexpected error: $($_.Exception.Message)" -Level 'ERROR'
    $rc = 1
}
exit ([int]$rc)
