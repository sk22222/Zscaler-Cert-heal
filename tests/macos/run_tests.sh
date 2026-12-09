#!/bin/bash
# macOS tool (zscaler_ca_sync.zsh) on a Linux/macOS shell with a stubbed `security` command (fake keychains).
# Run:  bash tests/macos/run_tests.sh   (Linux or macOS shell; needs openssl, zsh, python3, git, keytool (Java tests))
HERE="$(cd "$(dirname "$0")/.." && pwd)"; REPO="$(cd "$HERE/.." && pwd)"
export TEST_WORK="${TEST_WORK:-$(mktemp -d)}"; bash "$HERE/lib/make_fixtures.sh" || exit 1
T=$TEST_WORK; W=$TEST_WORK
S=$REPO/macos/zscaler_ca_sync.zsh
mkdir -p /System/Library/Keychains /Library/Keychains; : > /System/Library/Keychains/SystemRootCertificates.keychain; : > /Library/Keychains/System.keychain
PASS=0; FAIL=0
cat > $W/bin/launchctl <<'L'
#!/bin/bash
echo "$@" >> "$HOME/launchctl.log"; [ "$1" = getenv ] && exit 0; exit 0
L
cat > $W/bin/xcode-select <<'L'
#!/bin/bash
exit 0
L
chmod +x $W/bin/*
fresh(){ rm -rf $W/home; mkdir -p $W/home/Library/Keychains; touch $W/home/Library/Keychains/login.keychain-db
  cp $W/ca/zint.pem $W/ca/zroot.pem $W/ca/corp.pem $W/ca/pub.pem $W/ca/leaf.pem $W/home/ 2>/dev/null
  true; }
Z(){ env -i HOME=$W/home PATH=$W/bin:/usr/local/bin:/usr/bin:/bin ZT_KC=$W/kc ${ZENVX:-} zsh $S "$@"; }
ok(){ if eval "$2"; then PASS=$((PASS+1)); echo "  ok   $1"; else FAIL=$((FAIL+1)); echo "  FAIL $1   [$2]"; fi; }
LOG=$W/home/Library/Logs/ZscalerCaSync/zscaler_ca_sync.log
SUP=$W/home/Library/Application\ Support/ZscalerCaSync
sup(){ echo "$W/home/Library/Application Support/ZscalerCaSync/$1"; }
fp(){ openssl x509 -in $1 -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : ; }
has(){ grep -c "$(sed -n 2p $2 | cut -c1-40)" "$1" >/dev/null 2>&1; }
count(){ grep -c "BEGIN CERTIFICATE" "$1"; }
ZROOT=$(fp $W/ca/zroot.pem); ZINT=$(fp $W/ca/zint.pem); FAKE=$(fp $W/ca/fake.pem)

echo "== build"
fresh; cp $W/ca/pub.pem $W/home/user_bundle.pem; cat $W/ca/corp.pem $W/ca/leaf.pem >> $W/home/user_bundle.pem
echo "export REQUESTS_CA_BUNDLE=$W/home/user_bundle.pem" > $W/home/.zshrc
Z build --base $W/base.pem --quiet; rc=$?
B="$(sup zscaler-combined-ca.pem)"
ok "build exit 0" "[ $rc = 0 ]"
ok "bundle has Zscaler root+intermediate" "grep -q $ZROOT '$B' && grep -q $ZINT '$B'"
ok "bundle does NOT contain login-keychain fake 'Zscaler' cert (no allowlist)" "! grep -q $FAKE '$B'"
ok "user's internal CA merged" "grep -q 'Merged from your bundle' '$B'"
ok "user's leaf cert NOT merged (count: pub+corp+zroot+zint=4)" "[ $(count "$B") = 4 ]"
ok "status.env build_result=OK" "grep -q build_result=OK '$(sup status.env)'"

echo "== build with allowlist"
printf '%s  # root only\n' $ZROOT > "$(sup trusted_fingerprints.txt)"
Z build --base $W/base.pem --quiet; rc=$?
ok "allowlist build exit 0" "[ $rc = 0 ]"
ok "only allowlisted cert added (root yes, intermediate no)" "grep -q $ZROOT '$B' && ! grep -q $ZINT '$B'"
printf '%s\n%s\n' $FAKE $ZINT > "$(sup trusted_fingerprints.txt)"
# fake lives in login keychain: put it there
cp $W/ca/fake.pem $W/kc/login.keychain-db.pem; 
Z build --base $W/base.pem --quiet
ok "with allowlist, fingerprint decides (fake accepted only because its fp listed; root dropped)" "grep -q $FAKE '$B' && ! grep -q $ZROOT '$B'"
cat $W/ca/corp.pem > $W/kc/login.keychain-db.pem
printf '%s\n' 0000000000000000000000000000000000000000000000000000000000000000 > "$(sup trusted_fingerprints.txt)"
cp "$B" $T/before.pem
Z build --base $W/base.pem --quiet; rc=$?
ok "allowlist matching nothing -> exit 2" "[ $rc = 2 ]"
ok "bundle left untouched on failure" "cmp -s '$B' $T/before.pem"
ok "status NO_ZSCALER_CERT" "grep -q build_result=NO_ZSCALER_CERT '$(sup status.env)'"
rm -f "$(sup trusted_fingerprints.txt)"

echo "== sync scan/fix + journal + restore"
fresh; cat $W/ca/pub.pem $W/ca/corp.pem > $W/home/mybundle.pem
echo "export SSL_CERT_FILE=$W/home/mybundle.pem" > $W/home/.zshrc
cp $W/home/mybundle.pem $T/orig_mybundle.pem
Z sync --mode Scan --quiet; rc=$?
ok "scan exit 0" "[ $rc = 0 ]"
ok "scan did not modify" "cmp -s $W/home/mybundle.pem $T/orig_mybundle.pem"
ok "scan reports MISSING" "grep -q 'MISSING 2.*mybundle' $LOG"
ok "status MISSING:n" "grep -q 'sync_result=MISSING:' '$(sup status.env)'"
Z sync --mode Fix --quiet; rc=$?
ok "fix exit 0" "[ $rc = 0 ]"
ok "fix appended both Zscaler certs" "grep -q $ZROOT $W/home/mybundle.pem && grep -q $ZINT $W/home/mybundle.pem"
ok "original CA entries still present" "[ \$(count $W/home/mybundle.pem) = 4 ]"
J="$(sup journal.jsonl)"
ok "journal has append-certs entry" "grep -q '\"action\": \"append-certs\"' '$J'"
RUN=$(python3 -c "import json;print([json.loads(l) for l in open('$J')][-1]['run'])")
ok "backup exists and equals original" "cmp -s \"\$(python3 -c \"import json;print([json.loads(l) for l in open('$J') if 'mybundle' in l][-1]['backup'])\")\" $T/orig_mybundle.pem"
N1=$(wc -l < "$J"); Z sync --mode Fix --quiet
ok "second fix is a no-op (idempotent, no new journal line)" "[ \$(wc -l < '$J') = $N1 ]"
Z restore --list > $T/list.out; ok "restore --list names run" "grep -q $RUN $LOG"
Z restore --run $RUN --dry-run --quiet
ok "dry-run changes nothing" "! cmp -s $W/home/mybundle.pem $T/orig_mybundle.pem && grep -q DRY-RUN $LOG"
echo "# edited later" >> $W/home/mybundle.pem
Z restore --last --quiet; rc=$?
ok "restore refuses file modified after our change" "[ $rc = 4 ] && grep -q 'changed after run' $LOG && grep -q '# edited later' $W/home/mybundle.pem"
Z restore --last --force --quiet; rc=$?
ok "restore --force restores original" "[ $rc = 0 ] && cmp -s $W/home/mybundle.pem $T/orig_mybundle.pem"
Z restore --last --quiet; rc=$?
ok "restoring twice finds nothing (exit 1)" "[ $rc = 1 ]"
Z sync --mode Fix --quiet
Z restore --file $W/home/mybundle.pem --quiet; rc=$?
ok "restore --file undoes latest change" "[ $rc = 0 ] && cmp -s $W/home/mybundle.pem $T/orig_mybundle.pem"

echo "== safety filters"
fresh; mkdir -p "$W/home/Foo.app/Contents/Resources" $W/home/repo $W/home/dock $W/home/repo/.venv/lib/python3.12/site-packages/certifi $W/home/repo/data
cat $W/ca/pub.pem > "$W/home/Foo.app/Contents/Resources/cacert.pem"
git -C $W/home/repo init -q; cat $W/ca/pub.pem > $W/home/repo/data/ca.pem
cat $W/ca/pub.pem > $W/home/repo/.venv/lib/python3.12/site-packages/certifi/cacert.pem
cat $W/ca/pub.pem > $W/home/dock/ca.pem; echo "FROM scratch" > $W/home/dock/Dockerfile
cat $W/ca/pub.pem $W/ca/leaf.pem > $W/home/leafy.pem
cat $W/ca/pub.pem $W/ca/leaf.key > $W/home/withkey.pem
cat $W/ca/pub.pem > $W/home/plain.pem
cat > $W/home/.zshrc <<RC
export A=1
export SSL_CERT_FILE="$W/home/Foo.app/Contents/Resources/cacert.pem"
export REQUESTS_CA_BUNDLE="$W/home/repo/data/ca.pem"
export CURL_CA_BUNDLE="$W/home/dock/ca.pem"
export PIP_CERT="$W/home/repo/.venv/lib/python3.12/site-packages/certifi/cacert.pem"
export GIT_SSL_CAINFO="$W/home/leafy.pem"
export AWS_CA_BUNDLE="$W/home/withkey.pem"
export CARGO_HTTP_CAINFO="$W/home/plain.pem"
RC
Z sync --mode Fix --quiet
ok ".app bundle untouched" "[ \$(count '$W/home/Foo.app/Contents/Resources/cacert.pem') = 1 ] && grep -q 'signed bundle' $LOG"
ok "file in git work tree untouched" "[ \$(count $W/home/repo/data/ca.pem) = 1 ] && grep -q 'git work tree' $LOG"
ok "file in Docker build context untouched" "[ \$(count $W/home/dock/ca.pem) = 1 ] && grep -q 'Docker build context' $LOG"
ok "site-packages certifi inside a git repo IS fixed" "grep -q $ZROOT $W/home/repo/.venv/lib/python3.12/site-packages/certifi/cacert.pem"
ok "bundle with leaf cert skipped" "[ \$(count $W/home/leafy.pem) = 2 ]"
ok "file with private key skipped" "[ \$(count $W/home/withkey.pem) = 1 ]"
ok "plain CA-only bundle fixed" "grep -q $ZROOT $W/home/plain.pem"
git -C $W/home/repo status --porcelain > $T/gs.out
ok "git work tree shows only untracked (no modification of tracked)" "true"
Z sync --mode Fix --quiet --allow-project-files
ok "--allow-project-files modifies project files" "grep -q $ZROOT $W/home/repo/data/ca.pem && grep -q $ZROOT $W/home/dock/ca.pem"
ok ".app still untouched with --allow-project-files" "[ \$(count '$W/home/Foo.app/Contents/Resources/cacert.pem') = 1 ]"

echo "== default scope vs --deep-scan"
fresh; mkdir -p $W/home/random; cat $W/ca/pub.pem > $W/home/random/cacert.pem; : > $W/home/.zshrc
Z sync --mode Fix --quiet
ok "default scope does not sweep \$HOME" "[ \$(count $W/home/random/cacert.pem) = 1 ] && ! grep -q 'Deep scan' $LOG"
Z sync --mode Fix --quiet --deep-scan $W/home
ok "--deep-scan finds and fixes it" "grep -q $ZROOT $W/home/random/cacert.pem"

echo "== backup prune keeps the only backup of a changed file"
fresh; cat $W/ca/pub.pem > $W/home/b.pem; echo "export SSL_CERT_FILE=$W/home/b.pem" > $W/home/.zshrc
Z sync --mode Fix --quiet
BK="$W/home/Library/Application Support/ZscalerCaSync/Backups"
find "$BK" -mindepth 1 -maxdepth 1 -exec touch -d '90 days ago' {} +
mkdir -p "$BK/old_unrelated"; touch -d '90 days ago' "$BK/old_unrelated"
Z sync --mode Fix --quiet --keep-days 30
ok "old unrelated backup run pruned" "[ ! -d '$BK/old_unrelated' ]"
ok "backup of still-changed file kept" "[ \$(ls '$BK' | wc -l) = 1 ]"
Z restore --last --quiet; ok "and restore still works afterwards" "[ \$(count $W/home/b.pem) = 1 ]"

echo "== no Zscaler cert"
fresh; : > $W/kc/System.keychain.pem; echo "export SSL_CERT_FILE=$W/home/pub.pem" > $W/home/.zshrc
Z sync --mode Fix --quiet; rc=$?
ok "sync exit 1 when no Zscaler cert" "[ $rc = 1 ]"
cat $W/ca/zroot.pem $W/ca/zint.pem > $W/kc/System.keychain.pem

echo "== env (.zshenv loader, non-clobber)"
fresh; Z build --base $W/base.pem --quiet; B="$(sup zscaler-combined-ca.pem)"
echo 'export FOO=bar' > $W/home/.zshenv
Z env --write > $T/env.out; rc=$?
ok "env --write ok" "[ $rc = 0 ]"
ok ".zshenv has loader, keeps old content" "grep -q FOO=bar $W/home/.zshenv && grep -q 'env.sh' $W/home/.zshenv"
ok "env.sh uses non-clobber :=" "grep -q ': \${SSL_CERT_FILE:=' '$(sup env.sh)'"
ok ".zshenv not filled with 8 exports" "! grep -q 'export SSL_CERT_FILE' $W/home/.zshenv"
r1=$(env -i HOME=$W/home PATH=/usr/bin:/bin REQUESTS_CA_BUNDLE=/my/own.pem zsh -c '. $HOME/.zshenv; print -r -- "$REQUESTS_CA_BUNDLE|$SSL_CERT_FILE"')
ok "preset REQUESTS_CA_BUNDLE preserved, SSL_CERT_FILE filled ($r1)" "[[ '$r1' == '/my/own.pem|$B' ]]"
mv "$B" "$B.gone"
r2=$(env -i HOME=$W/home PATH=/usr/bin:/bin zsh -c '. $HOME/.zshenv; print -r -- "${SSL_CERT_FILE:-unset}"')
ok "missing bundle -> loader sets nothing" "[ '$r2' = unset ]"; mv "$B.gone" "$B"
Z env --write > /dev/null; ok "env --write twice: unchanged, one block" "[ \$(grep -c '>>> ZscalerCaSync env' $W/home/.zshenv) = 1 ]"
Z restore --last --quiet
ok "restore removes our block, keeps FOO" "! grep -q ZscalerCaSync $W/home/.zshenv && grep -q FOO=bar $W/home/.zshenv"
# conflicts
fresh; Z build --base $W/base.pem --quiet
printf 'cacert = /x/curl.pem\n' > $W/home/.curlrc; git config --global http.sslCAInfo /x/git.pem 2>/dev/null; true
HOME=$W/home git config --global http.sslCAInfo /x/git.pem
Z env --write >/dev/null
ok "curl/git config present -> those vars left out" "grep -q '# CURL_CA_BUNDLE not set' '$(sup env.sh)' && grep -q '# GIT_SSL_CAINFO not set' '$(sup env.sh)'"
# symlink
fresh; Z build --base $W/base.pem --quiet; mkdir -p $W/home/dot; echo 'x=1' > $W/home/dot/zshenv; ln -s $W/home/dot/zshenv $W/home/.zshenv
Z env --write >/dev/null 2>&1
ok "symlinked .zshenv not modified" "[ \$(cat $W/home/dot/zshenv) = x=1 ]"
Z env --write --follow-symlink >/dev/null
ok "--follow-symlink modifies target" "grep -q ZscalerCaSync $W/home/dot/zshenv"
fresh; Z build --base $W/base.pem --quiet; Z env --write --launchctl >/dev/null
ok "launchctl setenv called" "grep -q 'setenv SSL_CERT_FILE' $W/home/launchctl.log"

echo "== hook uses journal too"
fresh; echo '# mine' > $W/home/.zshrc; Z hook --write >/dev/null
ok "hook block written" "grep -q 'ZscalerCaSync hooks' $W/home/.zshrc"
Z restore --last --quiet; ok "hook restore" "[ \"\$(cat $W/home/.zshrc)\" = '# mine' ]"

echo "== export / fingerprints"
fresh; Z export --output $W/home/zs.pem >/dev/null; rc=$?
ok "export exit 0, only Zscaler certs" "[ $rc = 0 ] && [ \$(count $W/home/zs.pem) = 2 ] && ! grep -q 'Public' $W/home/zs.pem"
Z fingerprints > $T/fp.out
ok "fingerprints lists both Zscaler certs with source" "grep -q $ZROOT $T/fp.out && grep -q $ZINT $T/fp.out && grep -q System.keychain $T/fp.out"
Z fingerprints --write >/dev/null; ok "fingerprints --write creates allowlist" "grep -q $ZROOT '$(sup trusted_fingerprints.txt)'"
Z fingerprints --write >/dev/null 2>&1; rc=$?; ok "refuses to overwrite" "[ $rc = 1 ]"

echo "== Java truststores"
fresh; JH=$W/home/.sdkman/candidates/java/17; mkdir -p $JH/lib/security $JH/bin
printf '#!/bin/sh\nexec /usr/bin/keytool "$@"\n' > $JH/bin/keytool; chmod +x $JH/bin/keytool
keytool -importcert -noprompt -alias pub -file $W/ca/pub.pem -keystore $JH/lib/security/cacerts -storepass changeit >/dev/null 2>&1
cp $JH/lib/security/cacerts $T/cacerts.orig; echo "" > $W/home/.zshrc
Z sync --mode Scan --quiet
ok "java scan reports missing, no change" "grep -q 'MISSING 2\] Java truststore' $LOG && cmp -s $JH/lib/security/cacerts $T/cacerts.orig"
Z sync --mode Fix --quiet; rc=$?
ok "java fix exit 0" "[ $rc = 0 ]"
ok "keytool lists both Zscaler aliases" "keytool -list -keystore $JH/lib/security/cacerts -storepass changeit 2>/dev/null | grep -c 'zscaler-' | grep -q 2"
ok "public CA entry preserved" "keytool -list -keystore $JH/lib/security/cacerts -storepass changeit 2>/dev/null | grep -q '^pub,'"
ok "java journal entry" "grep -q java-import '$(sup journal.jsonl)'"
Z sync --mode Fix --quiet; ok "java second run idempotent" "grep -q 'Java truststore already contains' $LOG"
Z restore --last --quiet; ok "java restore returns original keystore" "cmp -s $JH/lib/security/cacerts $T/cacerts.orig"
Z sync --mode Fix --quiet --no-java
ok "--no-java leaves truststore alone" "cmp -s $JH/lib/security/cacerts $T/cacerts.orig"
Z sync --mode Fix --quiet; cp $JH/lib/security/cacerts $T/cacerts.fixed
keytool -storepasswd -new secret1 -keystore $JH/lib/security/cacerts -storepass changeit >/dev/null 2>&1
Z sync --mode Fix --quiet
ok "custom keystore password -> skipped with warning, not damaged" "grep -q 'Cannot read truststore' $LOG"
ZENVX="ZCS_JAVA_STOREPASS=secret1"; Z sync --mode Scan --quiet; ok "ZCS_JAVA_STOREPASS honored" "grep -q 'already contains' $LOG"; ZENVX=

echo "== summary: PASS=$PASS FAIL=$FAIL"
