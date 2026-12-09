#!/bin/bash
# Windows tool (Sync-ZscalerCaBundles.ps1) under PowerShell 7 on Linux/macOS; certificate sources are replaced by -TrustSource.
# Run:  bash tests/windows/run_tests.sh   (Linux or macOS shell; needs openssl, PowerShell 7 (set PWSH=/path/to/pwsh), python3, git, keytool (Java tests))
HERE="$(cd "$(dirname "$0")/.." && pwd)"; REPO="$(cd "$HERE/.." && pwd)"
export TEST_WORK="${TEST_WORK:-$(mktemp -d)}"; bash "$HERE/lib/make_fixtures.sh" || exit 1
T=$TEST_WORK; W=$TEST_WORK
PS="${PWSH:-pwsh}"; S=$REPO/windows/Sync-ZscalerCaBundles.ps1; HM=$W/whome
PASS=0; FAIL=0
ZS=$W/wsrc; rm -rf $ZS; mkdir -p $ZS; cp $W/ca/zroot.pem $ZS/zroot.crt; cp $W/ca/zint.pem $ZS/zint.crt
fresh(){ rm -rf $HM; mkdir -p $HM; }
Z(){ env -i HOME=$HM PATH=/usr/bin:/bin:/usr/local/bin DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 ${ZENVX:-} $PS -NoProfile -File $S "$@"; }
ZT(){ Z "$@" -TrustSource $ZS; }
ok(){ if eval "$2"; then PASS=$((PASS+1)); echo "  ok   $1"; else FAIL=$((FAIL+1)); echo "  FAIL $1   [$2]"; fi; }
count(){ grep -c "BEGIN CERTIFICATE" "$1"; }
fp(){ openssl x509 -in $1 -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : ; }
ZROOT=$(fp $W/ca/zroot.pem); ZINT=$(fp $W/ca/zint.pem)
AD=$HM/.local/share/ZscalerCaSync; LOG=$AD/zscaler_ca_sync.log; J=$AD/journal.jsonl; B=$AD/zscaler-combined-ca.pem

echo "== build"
fresh; cat $W/ca/pub.pem $W/ca/corp.pem $W/ca/leaf.pem > $HM/mine.pem
ZENVX="REQUESTS_CA_BUNDLE=$HM/mine.pem" ZT -Mode Build -Base $W/base.pem -Quiet; rc=$?
ok "build exit 0" "[ $rc = 0 ]"
ok "bundle has Zscaler root+int" "grep -q $ZROOT <(openssl x509 -in $W/ca/zroot.pem -noout -subject) || true; [ \$(grep -c 'Zscaler cert' $B) = 2 ]"
ok "bundle: pub + 2 zscaler + corp merged, leaf not = 4" "[ \$(count $B) = 4 ]"
ok "status OK" "grep -q build_result=OK $AD/status.env"
printf '%s\n' $ZROOT > $HM/allow.txt
ZT -Mode Build -Base $W/base.pem -Quiet -Allowlist $HM/allow.txt; ok "allowlist: only root" "[ \$(grep -c 'Zscaler cert' $B) = 1 ] && grep -q 'Zscaler Root CA' $B"
printf '%064d\n' 0 > $HM/a0.txt; cp $B $T/wbefore.pem
ZT -Mode Build -Base $W/base.pem -Quiet -Allowlist $HM/a0.txt; rc=$?
ok "allowlist matches nothing -> exit 2, bundle untouched" "[ $rc = 2 ] && cmp -s $B $T/wbefore.pem && grep -q NO_ZSCALER_CERT $AD/status.env"

echo "== sync/fix/restore"
fresh; cat $W/ca/pub.pem $W/ca/corp.pem > $HM/mybundle.pem; cp $HM/mybundle.pem $T/worig.pem
export_env="SSL_CERT_FILE=$HM/mybundle.pem"
ZENVX=$export_env ZT -Mode Scan -Quiet -NoJava; ok "scan exit 0, unchanged" "[ $? = 0 ] && cmp -s $HM/mybundle.pem $T/worig.pem && grep -q 'MISSING 2.*mybundle' $LOG"
ZENVX=$export_env ZT -Mode Fix -Quiet -NoJava; rc=$?
ok "fix: both appended, originals kept" "[ $rc = 0 ] && grep -q 'Zscaler Root CA' $HM/mybundle.pem && [ \$(count $HM/mybundle.pem) = 4 ]"
RUN=$(python3 -c "import json;print([json.loads(l) for l in open('$J')][-1]['run'])")
ok "journal + backup equal original" "cmp -s \"\$(python3 -c \"import json;print([json.loads(l) for l in open('$J')][-1]['backup'])\")\" $T/worig.pem"
N=$(wc -l < $J); ZENVX=$export_env ZT -Mode Fix -Quiet -NoJava; ok "idempotent" "[ \$(wc -l < $J) = $N ]"
Z -Mode Restore -List | grep -q $RUN; ok "restore -List" "[ $? = 0 ]"
Z -Mode Restore -Last -DryRun -Quiet; ok "dry run" "! cmp -s $HM/mybundle.pem $T/worig.pem"
echo "# later" >> $HM/mybundle.pem; Z -Mode Restore -Last -Quiet; rc=$?
ok "refuses modified file (exit 4)" "[ $rc = 4 ] && grep -q '# later' $HM/mybundle.pem"
Z -Mode Restore -Last -Force -Quiet; ok "-Force restores" "cmp -s $HM/mybundle.pem $T/worig.pem"
Z -Mode Restore -Last -Quiet 2>/dev/null; ok "second restore: exit 1" "[ $? = 1 ]"
ZENVX=$export_env ZT -Mode Fix -Quiet -NoJava; Z -Mode Restore -File $HM/mybundle.pem -Quiet; ok "restore -File" "cmp -s $HM/mybundle.pem $T/worig.pem"
ok "no BOM in written bundle" "! head -c3 $HM/mybundle.pem | grep -q $'\xef\xbb\xbf'"

echo "== safety"
fresh; mkdir -p $HM/Foo.msix/x $HM/repo/data $HM/dock $HM/repo/.venv/Lib/site-packages/certifi
cat $W/ca/pub.pem > $HM/Foo.msix/x/cacert.pem; git -C $HM/repo init -q; cat $W/ca/pub.pem > $HM/repo/data/ca.pem
cat $W/ca/pub.pem > $HM/repo/.venv/Lib/site-packages/certifi/cacert.pem
cat $W/ca/pub.pem > $HM/dock/ca.pem; echo "FROM scratch" > $HM/dock/Dockerfile
cat $W/ca/pub.pem $W/ca/leaf.pem > $HM/leafy.pem; cat $W/ca/pub.pem $W/ca/leaf.key > $HM/withkey.pem; cat $W/ca/pub.pem > $HM/plain.pem
ZENVX="SSL_CERT_FILE=$HM/Foo.msix/x/cacert.pem REQUESTS_CA_BUNDLE=$HM/repo/data/ca.pem CURL_CA_BUNDLE=$HM/dock/ca.pem GIT_SSL_CAINFO=$HM/leafy.pem AWS_CA_BUNDLE=$HM/withkey.pem CARGO_HTTP_CAINFO=$HM/plain.pem" ZT -Mode Fix -Quiet -NoJava
ok "packaged app untouched" "[ \$(count $HM/Foo.msix/x/cacert.pem) = 1 ]"
ok "git work tree untouched" "[ \$(count $HM/repo/data/ca.pem) = 1 ]"
ok "Docker context untouched" "[ \$(count $HM/dock/ca.pem) = 1 ]"
ok "venv certifi in a repo fixed (found by default)" "grep -q 'Zscaler' $HM/repo/.venv/Lib/site-packages/certifi/cacert.pem"
ok "leaf bundle skipped" "[ \$(count $HM/leafy.pem) = 2 ]"
ok "private key file skipped" "[ \$(count $HM/withkey.pem) = 1 ]"
ok "plain CA bundle fixed" "grep -q Zscaler $HM/plain.pem"
ZENVX="REQUESTS_CA_BUNDLE=$HM/repo/data/ca.pem" ZT -Mode Fix -Quiet -NoJava -AllowProjectFiles; ok "-AllowProjectFiles" "grep -q Zscaler $HM/repo/data/ca.pem"

echo "== deep scan / prune / no cert"
fresh; mkdir -p $HM/random; cp $W/ca/pub.pem $HM/random/cacert.pem
ZT -Mode Fix -Quiet -NoJava; ok "no sweep by default" "[ \$(count $HM/random/cacert.pem) = 1 ]"
ZT -Mode Fix -Quiet -NoJava -SearchRoots $HM/random; ok "-SearchRoots fixes it" "grep -q Zscaler $HM/random/cacert.pem"
fresh; cp $W/ca/pub.pem $HM/b.pem; ZENVX="SSL_CERT_FILE=$HM/b.pem" ZT -Mode Fix -Quiet -NoJava
find $AD/Backups -mindepth 1 -maxdepth 1 -exec touch -d '90 days ago' {} +; mkdir $AD/Backups/old_x; touch -d '90 days ago' $AD/Backups/old_x
ZENVX="SSL_CERT_FILE=$HM/b.pem" ZT -Mode Fix -Quiet -NoJava -KeepDays 30
ok "prune: old unrelated gone, needed kept" "[ ! -d $AD/Backups/old_x ] && [ \$(ls $AD/Backups | wc -l) = 1 ]"
Z -Mode Restore -Last -Quiet; ok "restore after prune" "[ \$(count $HM/b.pem) = 1 ]"
fresh; Z -Mode Fix -Quiet -NoJava -TrustSource /nonexistent; ok "exit 1 without Zscaler cert" "[ $? = 1 ]"

echo "== env (User scope) / export / fingerprints / status / schedule"
fresh; ZT -Mode Build -Base $W/base.pem -Quiet
ZENVX="REQUESTS_CA_BUNDLE=/my/own.pem" Z -Mode Env -Quiet -Write; ok "env -Write runs" "[ $? = 0 ]"
ok "preset var left alone (logged)" "grep -q 'REQUESTS_CA_BUNDLE already set' $LOG"
ok "journal has env-var entries for the others" "[ \$(grep -c env-var $J) -ge 1 ]"
Z -Mode Env -Quiet -Write -Output "$B" 2>/dev/null
Z -Mode Restore -List | grep -q env-var; ok "restore -List shows env-var" "[ $? = 0 ]"
fresh; ZT -Mode Export -Output $HM/zs.pem >/dev/null; ok "export only Zscaler" "[ \$(count $HM/zs.pem) = 2 ]"
ZT -Mode Fingerprints > $T/wfp.out; ok "fingerprints lists both" "grep -q $ZROOT $T/wfp.out && grep -q $ZINT $T/wfp.out"
ZT -Mode Fingerprints -Write >/dev/null; ok "fingerprints -Write" "grep -q $ZROOT $AD/trusted_fingerprints.txt"
ZT -Mode Fingerprints -Write >/dev/null 2>&1; ok "refuses overwrite" "[ $? = 1 ]"
Z -Mode Status | grep -q . ; ok "status runs" "[ $? = 0 ]"
Z -Mode Schedule | grep -q "ZscalerCaSync"; ok "schedule prints the task" "[ $? = 0 ]"
echo "== Java"
fresh; JH=$HM/.jdks/17; mkdir -p $JH/lib/security $JH/bin; printf '#!/bin/sh\nexec /usr/bin/keytool "$@"\n' > $JH/bin/keytool; chmod +x $JH/bin/keytool
keytool -importcert -noprompt -alias pub -file $W/ca/pub.pem -keystore $JH/lib/security/cacerts -storepass changeit >/dev/null 2>&1; cp $JH/lib/security/cacerts $T/wcacerts.orig
ZT -Mode Scan -Quiet; ok "java scan: missing, unchanged" "grep -q 'MISSING 2\] Java' $LOG && cmp -s $JH/lib/security/cacerts $T/wcacerts.orig"
ZT -Mode Fix -Quiet; ok "java fix: 2 aliases, original kept" "[ \$(keytool -list -keystore $JH/lib/security/cacerts -storepass changeit 2>/dev/null | grep -c 'zscaler-') = 2 ] && keytool -list -keystore $JH/lib/security/cacerts -storepass changeit 2>/dev/null | grep -q '^pub,'"
ZT -Mode Fix -Quiet; ok "java idempotent" "grep -q 'Java truststore already contains' $LOG"
Z -Mode Restore -Last -Quiet; ok "java restore" "cmp -s $JH/lib/security/cacerts $T/wcacerts.orig"
ZT -Mode Fix -Quiet -NoJava; ok "-NoJava" "cmp -s $JH/lib/security/cacerts $T/wcacerts.orig"
echo "== summary: PASS=$PASS FAIL=$FAIL"
