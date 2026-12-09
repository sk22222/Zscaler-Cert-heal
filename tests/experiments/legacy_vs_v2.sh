#!/bin/bash
# Runs the ORIGINAL tools and v2 on the same fixtures and records, per file, whether each one modified it.
# Usage: PWSH=/path/to/pwsh experiments/legacy_vs_v2.sh   (macOS tools run under zsh with a stub `security`)
# Needs: zsh, python3, openssl, git. Creates /System/Library/Keychains/... placeholders (the macOS tools check they exist).
HERE="$(cd "$(dirname "$0")/.." && pwd)"; REPO="$(cd "$HERE/.." && pwd)"
export TEST_WORK="${TEST_WORK:-$(mktemp -d)}"; bash "$HERE/lib/make_fixtures.sh"; W=$TEST_WORK
mkdir -p /System/Library/Keychains /Library/Keychains; : > /System/Library/Keychains/SystemRootCertificates.keychain; : > /Library/Keychains/System.keychain
HM=$W/home

mkfix(){ rm -rf $HM; mkdir -p $HM/Library/Keychains; touch $HM/Library/Keychains/login.keychain-db
  mkdir -p $HM/plain $HM/Foo.app/Contents/Resources $HM/leafy $HM/keyed $HM/repo/data $HM/dock $HM/repo/.venv/lib/python3.12/site-packages/certifi
  cat $W/ca/pub.pem $W/ca/corp.pem > $HM/plain/ca-bundle.pem
  cp $W/ca/pub.pem $HM/Foo.app/Contents/Resources/cacert.pem
  cat $W/ca/pub.pem $W/ca/leaf.pem > $HM/leafy/ca-bundle.crt
  cat $W/ca/pub.pem $W/ca/leaf.key > $HM/keyed/cacert.pem
  git -C $HM/repo init -q; cp $W/ca/pub.pem $HM/repo/data/cacert.pem
  cp $W/ca/pub.pem $HM/dock/cacert.pem; echo "FROM scratch" > $HM/dock/Dockerfile
  cp $W/ca/pub.pem $HM/repo/.venv/lib/python3.12/site-packages/certifi/cacert.pem
  for f in $(find $HM -type f \( -name '*.pem' -o -name '*.crt' \) -not -name '*.orig' -not -path '*/Keychains/*'); do cp $f $f.orig; done; }
declare -A WHAT=( [plain/ca-bundle.pem]="ordinary CA bundle (public + internal CA)" [Foo.app/Contents/Resources/cacert.pem]="bundle inside a signed .app" [leafy/ca-bundle.crt]="file with a CA + a leaf (server) cert" [keyed/cacert.pem]="file that also holds a private key" [repo/data/cacert.pem]="bundle inside a developer's git repo" [dock/cacert.pem]="bundle in a Docker build context" [repo/.venv/lib/python3.12/site-packages/certifi/cacert.pem]="venv certifi inside a repo (should be fixed)" )
ORDER=(plain/ca-bundle.pem repo/.venv/lib/python3.12/site-packages/certifi/cacert.pem Foo.app/Contents/Resources/cacert.pem leafy/ca-bundle.crt keyed/cacert.pem repo/data/cacert.pem dock/cacert.pem)
changed(){ if cmp -s "$HM/$1" "$HM/$1.orig"; then echo no; else echo YES; fi; }
runmac(){ env -i HOME=$HM PATH=$W/bin:/usr/local/bin:/usr/bin:/bin ZT_KC=$W/kc zsh "$@" </dev/null >/dev/null 2>&1; }
# NOTE: the original macOS script was saved with Windows (CRLF) line endings; zsh cannot run it like that
# ("command not found: ^M"). We strip the CRs for this comparison. (Fix: .gitattributes  *.zsh text eol=lf)
tr -d '\r' < "$HERE/legacy/zscaler_ca_sync_original.zsh" > $W/orig.zsh
mkdir -p $W/zs; cp $W/ca/zroot.pem $W/ca/zint.pem $W/zs/
report(){ r="$(changed $1)"; if [ "$NA_VENV" = 1 ] && [ "$1" = "repo/.venv/lib/python3.12/site-packages/certifi/cacert.pem" ]; then r="n/a (its venv rule matches only Windows path separators; cannot be exercised on this Linux harness)"; fi; printf '| %s | `%s` | %s |\n' "${WHAT[$1]}" "$1" "$r"; }

echo "## macOS original (zscaler_ca_sync_original.zsh sync --mode Fix)"; echo
mkfix
echo "As shipped (after stripping the CRLF line endings):"; echo '```'
env -i HOME=$HM PATH=$W/bin:/usr/local/bin:/usr/bin:/bin ZT_KC=$W/kc zsh $W/orig.zsh sync --mode Fix </dev/null 2>&1 | tail -2; echo "exit code: ${PIPESTATUS[0]}"; echo '```'; echo
echo "With ONLY the failing line (\`trap ... RETURN\`, which zsh does not support) deleted, to see what the rest of the original would do:"; echo
grep -v "trap 'rm -rf \"\$tmp_dir\"' RETURN" $W/orig.zsh > $W/orig_fixed_trap.zsh
runmac $W/orig_fixed_trap.zsh sync --mode Fix
echo "| Fixture | File | Modified by original? |"; echo "|---|---|---|"; for f in "${ORDER[@]}"; do report $f; done
echo; echo "## macOS v2 (zscaler_ca_sync.zsh sync --mode Fix --deep-scan <home>)"; echo
mkfix; runmac $REPO/macos/zscaler_ca_sync.zsh sync --mode Fix --quiet --deep-scan "$HM"
echo "(run with --deep-scan on the same folder so v2 sees the same files the original swept; v2's default scope looks at fewer places)"; echo
echo "| Fixture | File | Modified by v2? |"; echo "|---|---|---|"; for f in "${ORDER[@]}"; do report $f; done

if [ -n "$PWSH" ] && [ -x "$PWSH" ]; then
  # The original PowerShell tool reads Cert:\ (Windows only). Replace just that one function with a shim that reads
  # the same test certificates, leaving all other original logic unchanged (one more harness-only tweak: backup file names also replace '/', see below).
  python3 - "$HERE/legacy/Sync-ZscalerCaBundles_original.ps1" "$W/legacy_shim.ps1" "$W/ca" <<'PY'
import re,sys
s=open(sys.argv[1]).read(); ca=sys.argv[3]
shim='''function Get-ZscalerStoreCerts {
    param([string]$Pattern)
    $found = @{}
    foreach ($n in 'zroot','zint') {
        $t = [System.IO.File]::ReadAllText("%s/$n.pem")
        $b = [Convert]::FromBase64String((($t -replace '-----[A-Z ]+-----','') -replace '\\s',''))
        $c = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($b)
        $found[$c.Thumbprint] = [PSCustomObject]@{ Thumbprint=$c.Thumbprint; Subject=$c.Subject; Issuer=$c.Issuer; StorePath='shim'; Pem=(Convert-CertToPem -Cert $c) }
    }
    return @($found.Values)
}
''' % ca
s=re.sub(r'function Get-ZscalerStoreCerts \{.*?\n\}\n\nfunction Get-CaEnvVarBundles', lambda m: shim+'\nfunction Get-CaEnvVarBundles', s, flags=re.S)
# second harness-only tweak: the original builds backup file names by replacing ':' and '\\' only, which is enough on
# Windows but leaves '/' on Linux, so on Linux its backups would fail for a reason that does not exist on Windows.
s=s.replace('"[:\\\\]"','"[:\\\\/]"')
open(sys.argv[2],'w').write(s)
PY
  runps(){ env -i HOME=$HM PATH=/usr/bin:/bin:/usr/local/bin $PWSH -NoProfile -File "$@" >/dev/null 2>&1; }
  echo; echo "## Windows original (Sync-ZscalerCaBundles_original.ps1 -Mode Fix -SearchRoots <home>; Cert: store read replaced by a shim; two CA variables set so it gets past the start-up crash, see above)"; echo
  mkfix; ZT=1 runps $W/legacy_shim.ps1 -Mode Fix -SearchRoots $HM -LogPath $W/l0.log -BackupDir $W/bk0
  echo "Original run with NO CA environment variables set (the normal state of a fresh machine), last output line (it crashes on .Count under Set-StrictMode; reproduced on PowerShell 7.4; it also crashes with exactly ONE variable set):"; echo '```'; tail -1 $W/l0.log; env -i HOME=$HM PATH=/usr/bin:/bin $PWSH -NoProfile -File $W/legacy_shim.ps1 -Mode Fix -SearchRoots $HM -LogPath $W/l0.log -BackupDir $W/bk0 2>&1 | tail -1; echo '```'; echo
  mkfix; runps_env(){ env -i HOME=$HM PATH=/usr/bin:/bin:/usr/local/bin SSL_CERT_FILE=$HM/plain/ca-bundle.pem REQUESTS_CA_BUNDLE=$HM/repo/data/cacert.pem $PWSH -NoProfile -File "$@" >/dev/null 2>&1; }
  runps_env $W/legacy_shim.ps1 -Mode Fix -SearchRoots $HM -LogPath $W/l.log -BackupDir $W/bk
  echo "| Fixture | File | Modified by original? |"; echo "|---|---|---|"; NA_VENV=1; for f in "${ORDER[@]}"; do report $f; done; NA_VENV=0
  echo; echo "## Windows v2 (Sync-ZscalerCaBundles.ps1 -Mode Fix -SearchRoots <home>)"; echo
  mkfix; runps $REPO/windows/Sync-ZscalerCaBundles.ps1 -Mode Fix -SearchRoots $HM -Quiet -NoJava -TrustSource $W/zs
  echo "| Fixture | File | Modified by v2? |"; echo "|---|---|---|"; for f in "${ORDER[@]}"; do report $f; done
fi
