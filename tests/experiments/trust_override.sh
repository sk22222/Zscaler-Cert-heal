#!/bin/bash
# Why the environment-variable policy changed: does pointing tools at a Zscaler-only bundle break internal CAs?
# Two local HTTPS servers: "internal" (signed by a corporate CA) and "inspected" (signed by a Zscaler-like CA).
# Five clients (curl, git, pip, python requests, python urllib), run under `env -i` so nothing leaks in.
# Needs: openssl, curl, git, pip3, python3 + requests. Output is Markdown.
HERE="$(cd "$(dirname "$0")/.." && pwd)"
export TEST_WORK="${TEST_WORK:-$(mktemp -d)}"; bash "$HERE/lib/make_fixtures.sh"; W=$TEST_WORK; cd $W
P1=18443; P2=18444
ext(){ printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n' > $1; }
ext srv.ext
mksrv(){ openssl req -newkey rsa:2048 -nodes -keyout $1.key -out $1.csr -subj "/CN=localhost" 2>/dev/null
  openssl x509 -req -in $1.csr -CA ca/$2.pem -CAkey ca/$2.key -CAcreateserial -out $1.crt -days 30 -extfile srv.ext 2>/dev/null; }
mksrv internal corp; mksrv inspected zroot
cat > srv.py <<PY
import http.server, ssl, threading
def run(port, crt, key):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self): self.send_response(404); self.end_headers(); self.wfile.write(b"nf")
        def log_message(self,*a): pass
    s = http.server.HTTPServer(("127.0.0.1", port), H)
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(crt, key)
    s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()
threading.Thread(target=run, args=($P1,"internal.crt","internal.key"), daemon=True).start()
run($P2, "inspected.crt", "inspected.key")
PY
python3 srv.py & SRV=$!; trap 'kill $SRV 2>/dev/null' EXIT; sleep 1
cat ca/pub.pem ca/corp.pem > user_bundle.pem                      # a developer's own bundle: public + internal CA
cat ca/pub.pem ca/zroot.pem ca/zint.pem > zs_only.pem              # what the ORIGINAL `build` produced: base + Zscaler, nothing else
cat ca/pub.pem ca/corp.pem ca/zroot.pem ca/zint.pem > merged.pem   # what v2 `build` produces: base + user's CAs + Zscaler
mkdir -p h; : > h/empty.conf

run() { env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=$W/h PIP_CONFIG_FILE=/dev/null "$@"; }
t_curl() { run "${@:2}" curl -s -o /dev/null --max-time 8 https://localhost:$1/ >/dev/null 2>&1; rc=$?; [ $rc -eq 0 ] && echo ok || { [ $rc -eq 60 ] && echo FAIL || echo err$rc; }; }
t_git()  { o=$(run "${@:2}" git ls-remote https://localhost:$1/x.git 2>&1); echo "$o" | grep -qi "certificate" && echo FAIL || echo ok; }
t_pip()  { o=$(run "${@:2}" pip3 download nosuch-zz --index-url https://localhost:$1/simple/ --no-deps --retries 0 --timeout 8 -d $W/pd 2>&1); echo "$o" | grep -qi "SSLError\|certificate verify" && echo FAIL || echo ok; }
t_req()  { o=$(run "${@:2}" python3 -c "
import requests
try: requests.get('https://localhost:$1/',timeout=8); print('ok')
except requests.exceptions.SSLError: print('FAIL')
except Exception: print('err')" 2>/dev/null); echo "${o:-err}"; }
t_urll() { o=$(run "${@:2}" python3 -c "
import urllib.request,urllib.error
try: urllib.request.urlopen('https://localhost:$1/',timeout=8)
except urllib.error.HTTPError: print('ok')
except Exception: print('FAIL')
else: print('ok')" 2>/dev/null); echo "${o:-err}"; }

echo "| Scenario | Tool | Internal site (corp CA) | Inspected site (Zscaler) |"; echo "|---|---|---|---|"
scen() { label="$1"; shift
  for c in curl git pip req urll; do a=$(t_$c $P1 "$@"); b=$(t_$c $P2 "$@"); n=$c; [ $c = req ] && n="python requests"; [ $c = urll ] && n="python urllib"
    printf '| %s | %s | %s | %s |\n' "$label" "$n" "$a" "$b"; done; }
vars() { b=$1; echo SSL_CERT_FILE=$b REQUESTS_CA_BUNDLE=$b CURL_CA_BUNDLE=$b PIP_CERT=$b GIT_SSL_CAINFO=$b; }

scen "1. Developer's own bundle (public + internal CA), Zscaler missing  [the problem]" $(vars $W/user_bundle.pem)
cp user_bundle.pem fixed_bundle.pem; cat ca/zroot.pem ca/zint.pem >> fixed_bundle.pem
scen "2. After sync --mode Fix appended the Zscaler certs to that same bundle  [the fix]" $(vars $W/fixed_bundle.pem)
scen "3. ORIGINAL env policy: every variable forced to a Zscaler-only combined bundle" $(vars $W/zs_only.pem)
scen "4. v2 env policy: combined bundle also contains the developer's CAs" $(vars $W/merged.pem)
# 5. precedence: curl's own config beats the environment variable
printf 'cacert = %s\n' $W/user_bundle.pem > h/.curlrc
a=$(t_curl $P1 CURL_CA_BUNDLE=$W/zs_only.pem); b=$(t_curl $P2 CURL_CA_BUNDLE=$W/zs_only.pem)
printf '| 5. ~/.curlrc has cacert=<own bundle>; ORIGINAL env policy sets CURL_CA_BUNDLE=<Zscaler-only> | curl | %s | %s |\n' "$a" "$b"
echo "  (curl keeps using ~/.curlrc, so the env var changes nothing: v2 leaves CURL_CA_BUNDLE out and fixes the file ~/.curlrc points to)" >&2
rm -f h/.curlrc
