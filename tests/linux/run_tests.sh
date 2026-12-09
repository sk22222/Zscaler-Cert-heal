#!/bin/bash
# Linux tool (zscaler_ca_sync.py).
# Run:  bash tests/linux/run_tests.sh   (Linux or macOS shell; needs openssl, python3, git, keytool (Java tests))
HERE="$(cd "$(dirname "$0")/.." && pwd)"; REPO="$(cd "$HERE/.." && pwd)"
export TEST_WORK="${TEST_WORK:-$(mktemp -d)}"; bash "$HERE/lib/make_fixtures.sh" || exit 1
T=$TEST_WORK; W=$TEST_WORK
S=$REPO/linux/zscaler_ca_sync.py
PASS=0; FAIL=0; HM=$W/lhome
ZS=$W/lsrc; rm -rf $ZS; mkdir -p $ZS; cat $W/ca/zroot.pem > $ZS/zroot.crt; cat $W/ca/zint.pem > $ZS/zint.crt; cat $W/ca/fake.pem > $ZS/fake_user.crt
rm -f $ZS/fake_user.crt
fresh(){ rm -rf $HM; mkdir -p $HM; }
Z(){ env -i HOME=$HM PATH=/usr/local/bin:/usr/bin:/bin ${ZENVX:-} python3 $S "$@"; }
ZT(){ Z "$1" --trust-source $ZS "${@:2}"; }
ok(){ if eval "$2"; then PASS=$((PASS+1)); echo "  ok   $1"; else FAIL=$((FAIL+1)); echo "  FAIL $1   [$2]"; fi; }
count(){ grep -c "BEGIN CERTIFICATE" "$1"; }
fp(){ openssl x509 -in $1 -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : ; }
ZROOT=$(fp $W/ca/zroot.pem); ZINT=$(fp $W/ca/zint.pem)
ST=$HM/.local/state/zscaler-ca-sync; DT=$HM/.local/share/zscaler-ca-sync; LOG=$ST/zscaler_ca_sync.log; J=$ST/journal.jsonl; B=$DT/zscaler-combined-ca.pem

echo "== build"
fresh; cat $W/ca/pub.pem $W/ca/corp.pem $W/ca/leaf.pem > $HM/mine.pem; echo "export REQUESTS_CA_BUNDLE=$HM/mine.pem" > $HM/.bashrc
ZT build --base $W/base.pem --quiet </dev/null; rc=$?
ok "build exit 0" "[ $rc = 0 ]"
ok "bundle has Zscaler root+int" "grep -q $ZROOT $B && grep -q $ZINT $B"
ok "internal CA merged, leaf not (pub+zroot+zint+corp=4)" "[ \$(count $B) = 4 ]"
ok "status build OK" "grep -q build_result=OK $ST/status.env"
printf '%s\n' $ZROOT > $HM/allow.txt
ZT build --base $W/base.pem --quiet --allowlist $HM/allow.txt; ok "allowlist: only root" "grep -q $ZROOT $B && ! grep -q $ZINT $B"
printf '%064d\n' 0 > $HM/allow0.txt; cp $B $T/lbefore.pem
ZT build --base $W/base.pem --quiet --allowlist $HM/allow0.txt; rc=$?
ok "allowlist matching nothing -> exit 2, bundle untouched" "[ $rc = 2 ] && cmp -s $B $T/lbefore.pem"
Z build --base $W/base.pem --quiet --trust-source /nonexistent; rc=$?; ok "no source certs -> exit 2" "[ $rc = 2 ]"

echo "== sync/fix/restore"
fresh; cat $W/ca/pub.pem $W/ca/corp.pem > $HM/mybundle.pem; cp $HM/mybundle.pem $T/lorig.pem; echo "export SSL_CERT_FILE=$HM/mybundle.pem" > $HM/.profile
ZT sync --quiet; ok "scan exit 0, file unchanged" "[ $? = 0 ] && cmp -s $HM/mybundle.pem $T/lorig.pem"
ok "scan logged MISSING" "grep -q 'MISSING 2.*mybundle' $LOG"
ZT sync --mode fix --quiet; rc=$?
ok "fix exit 0, both certs appended, originals kept" "[ $rc = 0 ] && grep -q $ZROOT $HM/mybundle.pem && grep -q $ZINT $HM/mybundle.pem && [ \$(count $HM/mybundle.pem) = 4 ]"
RUN=$(python3 -c "import json;print([json.loads(l) for l in open('$J')][-1]['run'])")
ok "journal entry and backup equal original" "cmp -s \"\$(python3 -c \"import json;print([json.loads(l) for l in open('$J')][-1]['backup'])\")\" $T/lorig.pem"
N=$(wc -l < $J); ZT sync --mode fix --quiet; ok "idempotent" "[ \$(wc -l < $J) = $N ]"
Z restore --list | grep -q $RUN; ok "restore --list shows run" "[ $? = 0 ]"
Z restore --last --dry-run --quiet; ok "dry run changes nothing" "! cmp -s $HM/mybundle.pem $T/lorig.pem"
echo "# later" >> $HM/mybundle.pem; Z restore --last --quiet; rc=$?
ok "refuses modified file (exit 4)" "[ $rc = 4 ] && grep -q '# later' $HM/mybundle.pem"
Z restore --last --force --quiet; ok "--force restores" "cmp -s $HM/mybundle.pem $T/lorig.pem"
Z restore --last --quiet 2>/dev/null; ok "second restore -> nothing (exit 1)" "[ $? = 1 ]"
ZT sync --mode fix --quiet; Z restore --file $HM/mybundle.pem --quiet; ok "restore --file" "cmp -s $HM/mybundle.pem $T/lorig.pem"

echo "== safety"
fresh; mkdir -p $HM/Foo.AppImage/x $HM/repo/data $HM/dock $HM/repo/.venv/lib/python3.12/site-packages/certifi
cat $W/ca/pub.pem > $HM/Foo.AppImage/x/cacert.pem; git -C $HM/repo init -q; cat $W/ca/pub.pem > $HM/repo/data/ca.pem
cat $W/ca/pub.pem > $HM/repo/.venv/lib/python3.12/site-packages/certifi/cacert.pem
cat $W/ca/pub.pem > $HM/dock/ca.pem; echo "FROM scratch" > $HM/dock/Dockerfile
cat $W/ca/pub.pem $W/ca/leaf.pem > $HM/leafy.pem; cat $W/ca/pub.pem $W/ca/leaf.key > $HM/withkey.pem; cat $W/ca/pub.pem > $HM/plain.pem
cat > $HM/.bashrc <<RC
export SSL_CERT_FILE="$HM/Foo.AppImage/x/cacert.pem"
export REQUESTS_CA_BUNDLE="$HM/repo/data/ca.pem"
export CURL_CA_BUNDLE="$HM/dock/ca.pem"
export GIT_SSL_CAINFO="$HM/leafy.pem"
export AWS_CA_BUNDLE="$HM/withkey.pem"
export CARGO_HTTP_CAINFO="$HM/plain.pem"
RC
ZT sync --mode fix --quiet
ok "AppImage untouched" "[ \$(count $HM/Foo.AppImage/x/cacert.pem) = 1 ]"
ok "git work tree untouched" "[ \$(count $HM/repo/data/ca.pem) = 1 ]"
ok "Docker context untouched" "[ \$(count $HM/dock/ca.pem) = 1 ]"
ok "venv certifi (found by default, inside a repo) fixed" "grep -q $ZROOT $HM/repo/.venv/lib/python3.12/site-packages/certifi/cacert.pem"
ok "leaf bundle skipped" "[ \$(count $HM/leafy.pem) = 2 ]"
ok "private key file skipped" "[ \$(count $HM/withkey.pem) = 1 ]"
ok "plain CA bundle fixed" "grep -q $ZROOT $HM/plain.pem"
ZT sync --mode fix --quiet --allow-project-files; ok "--allow-project-files" "grep -q $ZROOT $HM/repo/data/ca.pem"

echo "== default scope / deep scan / prune / no cert"
fresh; mkdir -p $HM/random; cp $W/ca/pub.pem $HM/random/cacert.pem
ZT sync --mode fix --quiet; ok "no sweep by default" "[ \$(count $HM/random/cacert.pem) = 1 ]"
ZT sync --mode fix --quiet --deep-scan $HM; ok "--deep-scan fixes it" "grep -q $ZROOT $HM/random/cacert.pem"
fresh; cp $W/ca/pub.pem $HM/b.pem; echo "export SSL_CERT_FILE=$HM/b.pem" > $HM/.bashrc; ZT sync --mode fix --quiet
find $DT/Backups -mindepth 1 -maxdepth 1 -exec touch -d '90 days ago' {} +; mkdir $DT/Backups/old_x; touch -d '90 days ago' $DT/Backups/old_x
ZT sync --mode fix --quiet --keep-days 30
ok "old unrelated backup pruned, needed one kept" "[ ! -d $DT/Backups/old_x ] && [ \$(ls $DT/Backups | wc -l) = 1 ]"
Z restore --last --quiet; ok "restore after prune works" "[ \$(count $HM/b.pem) = 1 ]"
fresh; echo "export SSL_CERT_FILE=$HM/x.pem" > $HM/.bashrc; Z sync --mode fix --quiet --trust-source /nonexistent; ok "sync exit 1 when no Zscaler cert" "[ $? = 1 ]"

echo "== env loader"
fresh; ZT build --base $W/base.pem --quiet; echo 'export FOO=bar' > $HM/.bashrc
Z env --write --quiet; ok "env --write ok" "grep -q env.sh $HM/.bashrc && grep -q FOO=bar $HM/.bashrc && [ -f $HM/.profile ] || grep -q env.sh $HM/.bashrc"
ok "env.sh non-clobber" "grep -q ': \${SSL_CERT_FILE:=' $DT/env.sh"
r1=$(env -i HOME=$HM PATH=/usr/bin:/bin REQUESTS_CA_BUNDLE=/my/own.pem sh -c '. $HOME/.local/share/zscaler-ca-sync/env.sh; echo "$REQUESTS_CA_BUNDLE|$SSL_CERT_FILE"')
ok "preset var kept, other filled ($r1)" "[ '$r1' = '/my/own.pem|$B' ]"
mv $B $B.x; r2=$(env -i HOME=$HM PATH=/usr/bin:/bin sh -c '. $HOME/.local/share/zscaler-ca-sync/env.sh; echo "${SSL_CERT_FILE:-unset}"'); mv $B.x $B
ok "missing bundle -> sets nothing" "[ '$r2' = unset ]"
Z env --write --quiet; ok "second write: one block per file" "[ \$(grep -c '>>> ZscalerCaSync' $HM/.bashrc) = 1 ]"
Z restore --last --quiet; ok "restore removes loader, keeps FOO" "! grep -q ZscalerCaSync $HM/.bashrc && grep -q FOO=bar $HM/.bashrc"
fresh; ZT build --base $W/base.pem --quiet; printf 'cacert = /x/c.pem\n' > $HM/.curlrc; Z env --write --quiet
ok ".curlrc cacert -> CURL_CA_BUNDLE left out" "grep -q '# CURL_CA_BUNDLE not set' $DT/env.sh"
fresh; ZT build --base $W/base.pem --quiet; mkdir $HM/dot; echo x=1 > $HM/dot/bashrc; ln -s $HM/dot/bashrc $HM/.bashrc; Z env --write --quiet
ok "symlinked .bashrc untouched" "[ \$(cat $HM/dot/bashrc) = x=1 ]"
fresh; ZT build --base $W/base.pem --quiet; Z env --write --quiet; ok "no profiles existed -> .profile created, restore deletes it" "[ -f $HM/.profile ]"; Z restore --last --quiet; ok "restore removed created file" "[ ! -f $HM/.profile ]"

echo "== export / fingerprints / schedule / status"
fresh; ZT export --output $HM/zs.pem >/dev/null; ok "export only Zscaler" "[ \$(count $HM/zs.pem) = 2 ]"
ZT fingerprints > $T/lfp.out; ok "fingerprints lists both" "grep -q $ZROOT $T/lfp.out && grep -q $ZINT $T/lfp.out"
ZT fingerprints --write >/dev/null; ok "fingerprints --write" "grep -q $ZROOT $HM/.config/zscaler-ca-sync/trusted_fingerprints.txt"
ZT fingerprints --write >/dev/null 2>&1; ok "refuses overwrite" "[ $? = 1 ]"
Z schedule | grep -q 'OnCalendar=daily'; ok "schedule prints units" "[ $? = 0 ]"
Z status | grep -q . ; ok "status runs" "[ $? = 0 ]"
Z --version | grep -q 2.0; ok "version" "[ $? = 0 ]"

echo "== Java"
fresh; JH=$HM/.sdkman/candidates/java/17; mkdir -p $JH/lib/security $JH/bin; printf '#!/bin/sh\nexec /usr/bin/keytool "$@"\n' > $JH/bin/keytool; chmod +x $JH/bin/keytool
keytool -importcert -noprompt -alias pub -file $W/ca/pub.pem -keystore $JH/lib/security/cacerts -storepass changeit >/dev/null 2>&1; cp $JH/lib/security/cacerts $T/lcacerts.orig
ZT sync --quiet; ok "java scan: missing, unchanged" "grep -q 'MISSING 2\] Java' $LOG && cmp -s $JH/lib/security/cacerts $T/lcacerts.orig"
ZT sync --mode fix --quiet; ok "java fix: 2 aliases, original kept" "[ \$(keytool -list -keystore $JH/lib/security/cacerts -storepass changeit 2>/dev/null | grep -c 'zscaler-') = 2 ] && keytool -list -keystore $JH/lib/security/cacerts -storepass changeit 2>/dev/null | grep -q '^pub,'"
ZT sync --mode fix --quiet; ok "java idempotent" "grep -q 'Java truststore already contains' $LOG"
Z restore --last --quiet; ok "java restore" "cmp -s $JH/lib/security/cacerts $T/lcacerts.orig"
ZT sync --mode fix --quiet --no-java; ok "--no-java" "cmp -s $JH/lib/security/cacerts $T/lcacerts.orig"
ZT sync --mode fix --quiet; keytool -storepasswd -new secret1 -keystore $JH/lib/security/cacerts -storepass changeit >/dev/null 2>&1; ZT sync --mode fix --quiet
ok "custom password skipped" "grep -q 'Cannot read truststore' $LOG"
echo "== summary: PASS=$PASS FAIL=$FAIL"
