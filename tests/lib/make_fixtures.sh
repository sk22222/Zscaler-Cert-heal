#!/bin/bash
# Creates throw-away test CAs under $TEST_WORK/ca (needs openssl). Usage: TEST_WORK=/tmp/zt lib/make_fixtures.sh
set -e
: "${TEST_WORK:?set TEST_WORK}"
mkdir -p "$TEST_WORK/ca" "$TEST_WORK/kc" "$TEST_WORK/bin"; cd "$TEST_WORK"
mkca(){ openssl req -x509 -newkey rsa:2048 -nodes -keyout ca/$1.key -out ca/$1.pem -days 365 -subj "/CN=$2" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" 2>/dev/null; }
mkca zroot "Zscaler Root CA"; mkca zint "Zscaler Intermediate Root CA"; mkca corp "Acme Internal Root"
mkca fake "Zscaler Root CA"; mkca pub "Public Root"
# a leaf (non-CA) certificate
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca/leaf.key -out ca/leaf.pem -days 30 -subj "/CN=leaf.example" \
  -addext "basicConstraints=critical,CA:FALSE" 2>/dev/null
cat ca/zroot.pem ca/zint.pem > kc/System.keychain.pem
cp ca/corp.pem kc/login.keychain-db.pem
: > kc/SystemRootCertificates.keychain.pem
cp ca/pub.pem base.pem
# stub of the macOS `security find-certificate -a -p <keychain>` command, serving the fake keychains above
cat > bin/security <<'SEC'
#!/bin/bash
kc="${@: -1}"; f="$ZT_KC/$(basename "$kc").pem"; [ -f "$f" ] && cat "$f"; exit 0
SEC
printf '#!/bin/bash\nexit 0\n' > bin/xcode-select
printf '#!/bin/bash\necho "$@" >> "$HOME/launchctl.log"; exit 0\n' > bin/launchctl
chmod +x bin/*
