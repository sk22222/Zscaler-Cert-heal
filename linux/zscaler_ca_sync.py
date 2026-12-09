#!/usr/bin/env python3
"""
Linux Zscaler CA bundle manager (standalone, Python 3.8+, standard library only).

Keeps the Zscaler root/intermediate certificates present in the CA bundles that developer tools use,
so TLS keeps working when Zscaler inspects traffic.

  build          Build one combined PEM: base bundle + Zscaler certs + CAs from the user's own bundles
  sync           Scan (default) or fix CA bundles, certifi copies and Java truststores
  env            Write a loader line to shell profiles + a generated env.sh (never overrides the user)
  restore        Undo changes recorded in the journal
  export         Write only the Zscaler certs (for Docker containers on this host)
  fingerprints   List / save the SHA-256 fingerprints to trust (allowlist)
  schedule       Install or remove a systemd *user* timer that runs build + sync --mode fix daily
  status         Print the machine-readable status file

Where the Zscaler certs come from: on Linux Zscaler Client Connector (or your admin) puts them in the system
trust store. This tool reads them from the usual anchor directories and system bundles; add more with
--trust-source FILE_OR_DIR (repeatable). It never changes the system store (that is root's job,
`update-ca-certificates` / `update-ca-trust`).

Exit codes: 0 ok | 1 other error | 2 build: no valid Zscaler cert | 3 missing prerequisite |
            4 sync: at least one fix failed
"""
import argparse
import base64
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

VERSION = "2.0"
HOME = os.path.expanduser("~")
XDG_STATE = os.environ.get("XDG_STATE_HOME") or os.path.join(HOME, ".local/state")
XDG_DATA = os.environ.get("XDG_DATA_HOME") or os.path.join(HOME, ".local/share")
XDG_CONFIG = os.environ.get("XDG_CONFIG_HOME") or os.path.join(HOME, ".config")
STATE_DIR = os.path.join(XDG_STATE, "zscaler-ca-sync")
DATA_DIR = os.path.join(XDG_DATA, "zscaler-ca-sync")
CONF_DIR = os.path.join(XDG_CONFIG, "zscaler-ca-sync")
LOG_PATH = os.path.join(STATE_DIR, "zscaler_ca_sync.log")
STATUS_PATH = os.path.join(STATE_DIR, "status.env")
JOURNAL_PATH = os.path.join(STATE_DIR, "journal.jsonl")
BACKUP_DIR = os.path.join(DATA_DIR, "Backups")
DEFAULT_BUNDLE = os.path.join(DATA_DIR, "zscaler-combined-ca.pem")
DEFAULT_EXPORT = os.path.join(DATA_DIR, "zscaler-ca.pem")
ENV_SH = os.path.join(DATA_DIR, "env.sh")
ALLOWLISTS = [os.path.join(CONF_DIR, "trusted_fingerprints.txt"), "/etc/zscaler-ca-sync/trusted_fingerprints.txt"]

ANCHOR_DIRS = ["/usr/local/share/ca-certificates", "/etc/pki/ca-trust/source/anchors",
               "/etc/ca-certificates/trust-source/anchors", "/usr/share/pki/ca-trust-source/anchors",
               "/etc/pki/trust/anchors"]
SYSTEM_BUNDLES = ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
                  "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem", "/etc/pki/tls/cert.pem"]

ENV_VARS = ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "PIP_CERT", "NODE_EXTRA_CA_CERTS",
            "GIT_SSL_CAINFO", "AWS_CA_BUNDLE", "CARGO_HTTP_CAINFO"]
READ_VARS = ENV_VARS + ["CERT_PATH", "npm_config_cafile"]
PROFILES = [".profile", ".bash_profile", ".bashrc", ".zshenv", ".zprofile", ".zshrc"]
LOADER_FILES = [".profile", ".bashrc", ".zshenv"]
ENV_START, ENV_END = "# >>> ZscalerCaSync env >>>", "# <<< ZscalerCaSync env <<<"

PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)
MAX_BUNDLE_BYTES = 5_000_000
LARGE_BUNDLE = 50
MAX_LOG_BYTES = 1_048_576

RUN_ID = time.strftime("%Y%m%d_%H%M%S")
QUIET = False
OPTS = argparse.Namespace(allowlist=None, trust_source=[], pattern="Zscaler", allow_project=False)


# ---------------------------------------------------------------------------
# Logging and status
# ---------------------------------------------------------------------------
def now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def rotate_log():
    try:
        if os.path.getsize(LOG_PATH) > MAX_LOG_BYTES:
            os.replace(LOG_PATH, LOG_PATH + ".1")
    except OSError:
        pass


def log(level, msg):
    line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [{RUN_ID}] [{level}] {msg}"
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass
    if QUIET:
        return
    if level in ("WARN", "ERROR"):
        print(line, file=sys.stderr)
    else:
        print(line)


def write_status(**kv):
    cur = {}
    try:
        with open(STATUS_PATH, encoding="utf-8") as f:
            for l in f:
                if "=" in l:
                    k, v = l.rstrip("\n").split("=", 1)
                    cur[k] = v
    except OSError:
        pass
    cur.update({k: str(v) for k, v in kv.items()})
    os.makedirs(STATE_DIR, exist_ok=True)
    atomic_write(STATUS_PATH, "".join(f"{k}={cur[k]}\n" for k in sorted(cur)))


def stamp(prefix):
    return {f"{prefix}_time": now_iso(), f"{prefix}_epoch": int(time.time()), f"{prefix}_run": RUN_ID}


# ---------------------------------------------------------------------------
# Certificates
# ---------------------------------------------------------------------------
def parse_pem(text):
    out = []
    for block in PEM_RE.findall(text):
        b64 = "".join(l.strip() for l in block.splitlines() if not l.startswith("-----"))
        if not b64:
            continue
        try:
            der = base64.b64decode(b64)
        except Exception:
            continue
        out.append((hashlib.sha256(der).hexdigest().upper(), der, base64.b64encode(der).decode()))
    return out


def wrap_pem(b64):
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) + \
           "\n-----END CERTIFICATE-----"


def cert_info(der):
    """(subject or None, expired)."""
    try:
        p = subprocess.run(["openssl", "x509", "-inform", "DER", "-noout", "-subject", "-checkend", "0"],
                           input=der, capture_output=True, timeout=15)
    except Exception:
        return None, False
    out = p.stdout.decode("utf-8", "replace")
    subj = next((l for l in out.splitlines() if l.startswith("subject")), "").strip()
    return (subj or None), ("will expire" in out)


_ca_cache = {}


def is_ca(der):
    """CA:TRUE, or a self-signed v1 root. Fails closed."""
    key = hashlib.sha256(der).digest()
    if key not in _ca_cache:
        try:
            p = subprocess.run(["openssl", "x509", "-inform", "DER", "-noout", "-text"],
                               input=der, capture_output=True, timeout=15)
            text = p.stdout.decode("utf-8", "replace")
            if "CA:TRUE" in text:
                res = True
            elif "Basic Constraints" in text:
                res = False
            else:
                subj = next((l.split(":", 1)[1].strip() for l in text.splitlines() if l.strip().startswith("Subject:")), None)
                iss = next((l.split(":", 1)[1].strip() for l in text.splitlines() if l.strip().startswith("Issuer:")), None)
                res = bool(subj) and subj == iss
        except Exception:
            res = False
        _ca_cache[key] = res
    return _ca_cache[key]


def load_allowlist():
    """Set of uppercase SHA-256 fingerprints, or None when no allowlist file exists."""
    paths = [OPTS.allowlist] if OPTS.allowlist else ALLOWLISTS
    fps, found = set(), False
    for p in paths:
        if p and os.path.isfile(p):
            found = True
            with open(p, encoding="utf-8", errors="replace") as f:
                for line in f:
                    tok = re.sub(r"[^0-9A-Fa-f]", "", line.split("#", 1)[0].strip().split(" ")[0])
                    if len(tok) == 64:
                        fps.add(tok.upper())
    return fps if found else None


def trust_source_files():
    """Files that may contain Zscaler certs: anchor dirs, system bundles, user-supplied sources."""
    srcs = list(OPTS.trust_source) or (ANCHOR_DIRS + SYSTEM_BUNDLES)
    files = []
    for s in srcs:
        s = os.path.expanduser(s)
        if os.path.isdir(s):
            for root, _, names in os.walk(s):
                files += [os.path.join(root, n) for n in sorted(names)
                          if n.endswith((".crt", ".pem", ".cer"))]
        elif os.path.isfile(s):
            files.append(s)
    return files


def source_certs():
    out = []
    for p in trust_source_files():
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            continue
        if "PRIVATE KEY" in text:
            continue
        for fp, der, b64 in parse_pem(text):
            out.append((fp, der, b64, p))
    return out


def zscaler_certs():
    """(found {fp: (subject, pem)}, expired_skipped, absent_allowlisted, used_allowlist)."""
    allow = load_allowlist()
    pat = re.compile(OPTS.pattern, re.I)
    found, expired, seen = {}, 0, set()
    for fp, der, b64, _ in source_certs():
        if fp in seen:
            continue
        seen.add(fp)
        if allow is not None and fp not in allow:
            continue
        subj, exp = cert_info(der)
        if allow is None and (not subj or not pat.search(subj)):
            continue
        if allow is None and not is_ca(der):
            continue
        if exp:
            expired += 1
            continue
        found[fp] = (" ".join((subj or "").split()), wrap_pem(b64))
    return found, expired, (sorted(allow - seen) if allow is not None else []), allow is not None


# ---------------------------------------------------------------------------
# Safety: where we must not write
# ---------------------------------------------------------------------------
PROTECTED_PREFIXES = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/etc/", "/snap/", "/nix/store/",
                      "/var/lib/", "/boot/", "/proc/", "/sys/")
INSTALLED_MARKERS = ("/site-packages/", "/dist-packages/", "/.pyenv/versions/", "/.sdkman/", "/miniconda3/",
                     "/miniforge3/", "/anaconda3/", "/pipx/venvs/", "/.local/share/uv/", "/.jenv/",
                     "/.asdf/", "/.gradle/jdks/", "/.jdks/", "/.nvm/versions/", "/.rustup/")
DOCKER_FILE_RE = re.compile(r"^(dockerfile.*|containerfile.*|\.dockerignore|(docker-)?compose(\.[\w-]+)?\.ya?ml)$")
_dir_cache = {}


def protected_reason(path):
    for pre in PROTECTED_PREFIXES:
        if path.startswith(pre):
            return f"inside system-managed location {pre}"
    for part in path.split("/"):
        if part.lower().endswith((".appimage", ".snap", ".flatpak")):
            return f"inside packaged app '{part}'"
    return None


def _dir_project_reason(d):
    chain, res = [], None
    while d.startswith(HOME + "/") and len(chain) < 12:
        if d in _dir_cache:
            res = _dir_cache[d]
            break
        chain.append(d)
        if os.path.exists(os.path.join(d, ".git")):
            res = f"inside a git work tree ({d})"
            break
        try:
            names = os.listdir(d)
        except OSError:
            names = []
        if any(DOCKER_FILE_RE.match(n.lower()) for n in names):
            res = f"inside a Docker build context ({d})"
            break
        d = os.path.dirname(d)
    for c in chain:
        _dir_cache[c] = res
    return res


def project_reason(path):
    if OPTS.allow_project or any(m in path for m in INSTALLED_MARKERS):
        return None
    return _dir_project_reason(os.path.dirname(path))


# ---------------------------------------------------------------------------
# Files, backups, journal
# ---------------------------------------------------------------------------
def sha256_file(p):
    try:
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def atomic_write(path, text):
    path = os.path.realpath(path)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".zcs.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        if os.path.exists(path):
            shutil.copymode(path, tmp)
        else:
            os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def backup_file(path):
    run_dir = os.path.join(BACKUP_DIR, RUN_ID)
    os.makedirs(run_dir, exist_ok=True)
    dest = os.path.join(run_dir, os.path.realpath(path).replace("/", "_"))
    shutil.copy2(path, dest)
    return dest


def journal_append(**entry):
    entry.setdefault("id", os.urandom(4).hex())
    entry["ts"], entry["run"] = now_iso(), RUN_ID
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(JOURNAL_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")
    return entry["id"]


def read_journal():
    out = []
    if os.path.isfile(JOURNAL_PATH):
        with open(JOURNAL_PATH, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass
    return out


def live_changes(entries):
    restored = {e.get("restores") for e in entries if e.get("action") == "restore"}
    return [e for e in entries if e.get("action") in ("append-certs", "rc-block", "java-import")
            and e.get("id") not in restored]


# ---------------------------------------------------------------------------
# Discovering the bundles the developer already uses
# ---------------------------------------------------------------------------
def clean_value(v):
    v = re.sub(r"\s+#.*$", "", v).strip()
    m = re.match(r"""^("[^"]*"|'[^']*'|[^;\s]*)""", v)  # stop at ; or whitespace unless quoted
    v = (m.group(1) if m else v).strip("\"'")
    v = v.replace("${HOME}", HOME).replace("$HOME", HOME)
    if v.startswith("~/"):
        v = os.path.join(HOME, v[2:])
    return v


def record_path(out, tag, name, v):
    v = clean_value(v)
    if not v:
        return
    log("INFO", f"[{tag}] {name} = '{v}'")
    if os.path.isfile(v):
        out.append(v)
    else:
        log("WARN", f"[{tag}] {name} points to a missing or non-file path: '{v}'")


def read_lines(p):
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            return f.read().splitlines()
    except OSError:
        return []


def git_global(key):
    try:
        r = subprocess.run(["git", "config", "--global", "--get", key], capture_output=True, text=True, timeout=10)
        return r.stdout.strip() if r.returncode == 0 else ""
    except Exception:
        return ""


PIP_CONFS = [os.path.join(XDG_CONFIG, "pip/pip.conf"), os.path.join(HOME, ".pip/pip.conf"), "/etc/pip.conf"]


def collect_user_bundles():
    out = []
    for name in READ_VARS:
        val = os.environ.get(name, "")
        if val:
            record_path(out, "ENV process", name, val)
        rx = re.compile(rf"^\s*(?:export\s+)?{re.escape(name)}=(.+)$")
        for prof in PROFILES:
            for line in read_lines(os.path.join(HOME, prof)):
                m = rx.match(line)
                if m:
                    record_path(out, f"ENV {prof}", name, m.group(1))
    for line in read_lines(os.path.join(HOME, ".npmrc")):
        m = re.match(r"^\s*cafile\s*=\s*(.+)$", line)
        if m:
            record_path(out, "NPMRC", "cafile", m.group(1))
    for line in read_lines(os.path.join(HOME, ".curlrc")):
        m = re.match(r'^\s*(?:--?)?cacert[\s=]+"?([^"]+)"?\s*$', line)
        if m:
            record_path(out, "CURLRC", "cacert", m.group(1))
    v = git_global("http.sslCAInfo")
    if v:
        record_path(out, "GITCONFIG", "http.sslCAInfo", v)
    for pc in PIP_CONFS:
        for line in read_lines(pc):
            m = re.match(r"^\s*cert\s*=\s*(.+)$", line)
            if m:
                record_path(out, "PIPCONF", "cert", m.group(1))
    return out


CERTIFI_GLOBS = [
    "~/.local/lib/python*/site-packages/certifi/cacert.pem",
    "~/*/.venv/lib/python*/site-packages/certifi/cacert.pem",
    "~/*/venv/lib/python*/site-packages/certifi/cacert.pem",
    "~/*/*/.venv/lib/python*/site-packages/certifi/cacert.pem",
    "~/.venv/lib/python*/site-packages/certifi/cacert.pem",
    "~/.pyenv/versions/*/lib/python*/site-packages/certifi/cacert.pem",
    "~/.pyenv/versions/*/envs/*/lib/python*/site-packages/certifi/cacert.pem",
    "~/miniforge3/lib/python*/site-packages/certifi/cacert.pem",
    "~/miniforge3/envs/*/lib/python*/site-packages/certifi/cacert.pem",
    "~/miniconda3/lib/python*/site-packages/certifi/cacert.pem",
    "~/miniconda3/envs/*/lib/python*/site-packages/certifi/cacert.pem",
    "~/anaconda3/lib/python*/site-packages/certifi/cacert.pem",
    "~/anaconda3/envs/*/lib/python*/site-packages/certifi/cacert.pem",
    "~/.local/pipx/venvs/*/lib/python*/site-packages/certifi/cacert.pem",
    "~/.local/share/pipx/venvs/*/lib/python*/site-packages/certifi/cacert.pem",
    "~/.local/share/uv/tools/*/lib/python*/site-packages/certifi/cacert.pem",
    "~/.cache/pre-commit/*/py_env-*/lib/python*/site-packages/certifi/cacert.pem",
    "/opt/*/lib/python*/site-packages/certifi/cacert.pem",
]


def discover_certifi():
    out = []
    for g in CERTIFI_GLOBS:
        out += glob.glob(os.path.expanduser(g))
    return out


DEEP_NAMES = {"cacert.pem", "ca-bundle.crt", "ca-bundle.pem", "curl-ca-bundle.crt", "ca-certificates.crt", "cert.pem"}
DEEP_PRUNE = {".git", "__pycache__", "node_modules", ".cache", ".Trash", ".local/share/Trash"}


def deep_scan(roots):
    out = []
    for root in roots:
        if not os.path.isdir(root):
            continue
        for d, dirs, files in os.walk(root, followlinks=False):
            dirs[:] = [x for x in dirs if x not in DEEP_PRUNE and not x.endswith(".AppImage")
                       and os.path.join(d, x) != BACKUP_DIR]
            for n in files:
                if n in DEEP_NAMES:
                    out.append(os.path.join(d, n))
    return out


# ---------------------------------------------------------------------------
# Java truststores
# ---------------------------------------------------------------------------
JAVA_GLOBS = ["/usr/lib/jvm/*", "/opt/java*", "/opt/jdk*", "/opt/openjdk*", "~/.sdkman/candidates/java/*",
              "~/.jdks/*", "~/.jenv/versions/*", "~/.asdf/installs/java/*", "~/.gradle/jdks/*",
              "~/.local/share/mise/installs/java/*"]


def java_truststores():
    homes = [h for h in [os.environ.get("JAVA_HOME", "")] + os.environ.get("ZCS_JAVA_HOMES", "").split(":") if h]
    for g in JAVA_GLOBS:
        homes += glob.glob(os.path.expanduser(g))
    seen, out = set(), []
    for h in homes:
        for ks_rel, kts in (("lib/security/cacerts", ("bin/keytool",)),
                            ("jre/lib/security/cacerts", ("jre/bin/keytool", "bin/keytool"))):
            ks = os.path.join(h, ks_rel)
            if not os.path.isfile(ks):
                continue
            real = os.path.realpath(ks)
            if real not in seen:
                seen.add(real)
                kt = next((os.path.join(h, r) for r in kts if os.access(os.path.join(h, r), os.X_OK)), None) \
                    or shutil.which("keytool")
                out.append((h, ks, real, kt))
            break
    return out


def keystore_fps(kt, ks, pw):
    try:
        r = subprocess.run([kt, "-list", "-rfc", "-keystore", ks, "-storepass", pw], capture_output=True, timeout=120)
    except Exception as e:
        return None, str(e)
    if r.returncode != 0:
        return None, (r.stdout + r.stderr).decode("utf-8", "replace").strip()[-200:]
    return {fp for fp, _, _ in parse_pem(r.stdout.decode("utf-8", "replace"))}, ""


def process_java(found, fix):
    pw = os.environ.get("ZCS_JAVA_STOREPASS", "changeit")
    missing_n = updated_n = 0
    for home, ks, real, kt in java_truststores():
        why = protected_reason(real)
        if why:
            log("INFO", f"[SKIP] Java truststore {why} (managed by the distro; root can refresh it with "
                        f"update-ca-certificates): {real}")
            continue
        if not kt:
            log("WARN", f"[JAVA-SKIP] No keytool found for {home}; truststore left unchanged: {real}")
            continue
        have, err = keystore_fps(kt, real, pw)
        if have is None:
            log("WARN", f"[JAVA-SKIP] Cannot read truststore (custom password?): {real} ({err})")
            continue
        missing = [(fp, s, pem) for fp, (s, pem) in found.items() if fp not in have]
        if not missing:
            log("INFO", f"[OK] Java truststore already contains Zscaler chain: {real}")
            continue
        missing_n += 1
        log("WARN", f"[MISSING {len(missing)}] Java truststore {real} (SHA256: {', '.join(m[0] for m in missing)})")
        if not fix:
            continue
        if not (os.access(real, os.W_OK) and os.access(os.path.dirname(real), os.W_OK)):
            log("WARN", f"[NO-WRITE] Java truststore not writable by this user, left unchanged: {real}")
            continue
        tmpdir = tempfile.mkdtemp(dir=os.path.dirname(real), prefix=".zcs.")
        try:
            before = sha256_file(real)
            backup = backup_file(real)
            tmp_ks = os.path.join(tmpdir, "cacerts")
            shutil.copy2(real, tmp_ks)
            for fp, s, pem in missing:
                pp = os.path.join(tmpdir, fp[:16] + ".pem")
                with open(pp, "w") as f:
                    f.write(pem + "\n")
                r = subprocess.run([kt, "-importcert", "-noprompt", "-trustcacerts", "-alias", "zscaler-" + fp[:12].lower(),
                                    "-file", pp, "-keystore", tmp_ks, "-storepass", pw], capture_output=True, timeout=120)
                if r.returncode != 0:
                    raise RuntimeError("keytool import failed: " + (r.stdout + r.stderr).decode("utf-8", "replace").strip()[-200:])
            chk, _ = keystore_fps(kt, tmp_ks, pw)
            if chk is None or not all(fp in chk for fp, _, _ in missing):
                raise RuntimeError("verification of the updated truststore failed")
            os.replace(tmp_ks, real)
            journal_append(action="java-import", path=real, backup=backup, sha_before=before,
                           sha_after=sha256_file(real), certs=[m[0] for m in missing])
            updated_n += 1
            log("CHANGE", f"[FIXED] Backed up to '{backup}' and imported {len(missing)} cert(s) into Java truststore '{real}'")
        except Exception as e:
            log("ERROR", f"Could not fix Java truststore '{real}': {e}")
            globals()["_errors"] += 1
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
    return missing_n, updated_n


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------
def need_tools():
    if not shutil.which("openssl"):
        msg = "'openssl' is required but not found (install the openssl package)."
        log("ERROR", msg)
        write_status(build_result="PREREQ_MISSING", sync_result="PREREQ_MISSING", **stamp("build"), **stamp("sync"))
        print("Error: " + msg, file=sys.stderr)
        sys.exit(3)


def find_base(base):
    if base:
        return base if os.path.isfile(base) else None
    for p in SYSTEM_BUNDLES:
        if os.path.isfile(p):
            return p
    try:
        import certifi  # noqa
        return certifi.where()
    except Exception:
        return None


def cmd_build(a):
    need_tools()
    rotate_log()
    out = a.output or DEFAULT_BUNDLE
    base = find_base(a.base)
    if not base:
        log("ERROR", "build: no base CA bundle found (tried the system bundles and certifi).")
        write_status(build_result="ERROR", build_exit=1, **stamp("build"))
        return 1
    found, expired, absent, allowed = zscaler_certs()
    if expired:
        log("INFO", f"build: ignored {expired} expired certificate(s).")
    if absent:
        log("WARN", f"build: {len(absent)} allowlisted fingerprint(s) not found in the trust sources: {', '.join(absent)}")
    if not allowed:
        log("INFO", "build: no fingerprint allowlist; trusting trust-source certs whose subject matches "
                    f"'{OPTS.pattern}'. Run 'fingerprints --write' to pin them.")
    if not found:
        log("ERROR", "build: no valid Zscaler certificates found" + (" in the fingerprint allowlist" if allowed else
                                                                     f" matching '{OPTS.pattern}'") +
            "; bundle NOT written. Is Zscaler Client Connector installed (certs in /usr/local/share/ca-certificates)?")
        log("ERROR", "build failed (exit 2); existing bundle, if any, left untouched.")
        write_status(build_result="NO_ZSCALER_CERT", build_exit=2, **stamp("build"))
        return 2
    seen, merged, added, user_added = set(), [], 0, 0
    with open(base, encoding="utf-8", errors="replace") as f:
        for fp, _, b64 in parse_pem(f.read()):
            if fp not in seen:
                seen.add(fp)
                merged.append(wrap_pem(b64))
    for fp, (subj, pem) in found.items():
        if fp not in seen:
            seen.add(fp)
            merged.append(f"# Zscaler cert: {subj} [{fp}]\n{pem}")
            added += 1
            log("INFO", f"build: Added Zscaler cert: {subj} [{fp}]")
    out_real = os.path.realpath(out)
    for p in sorted({os.path.realpath(x) for x in collect_user_bundles()}):
        if p == out_real or not os.path.isfile(p):
            continue
        try:
            if os.path.getsize(p) > MAX_BUNDLE_BYTES:
                continue
            text = open(p, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        if "PRIVATE KEY" in text:
            continue
        parsed = parse_pem(text)
        small, n = len(parsed) < LARGE_BUNDLE, 0
        for fp, der, b64 in parsed:
            if fp in seen or (small and (not is_ca(der) or cert_info(der)[1])):
                continue
            seen.add(fp)
            merged.append((f"# Merged from your bundle {p}\n" if n == 0 else "") + wrap_pem(b64))
            n += 1
        if n:
            user_added += n
            log("INFO", f"build: Merged {n} CA cert(s) from your bundle {p}")
    os.makedirs(os.path.dirname(out_real), exist_ok=True)
    atomic_write(out, "\n".join(merged) + "\n")
    log("INFO", f"build: Wrote {len(merged)} cert(s) to {out} ({added} Zscaler, {user_added} from your bundles; base: {base})")
    write_status(build_result="OK", build_exit=0, **stamp("build"))
    if a.apply_env:
        return cmd_env(argparse.Namespace(bundle=out, write=True, follow_symlink=False))
    return 0


def cmd_export(a):
    need_tools()
    found, _, _, _ = zscaler_certs()
    if not found:
        print("Error: no valid Zscaler certificates found.", file=sys.stderr)
        return 2
    out = a.output or DEFAULT_EXPORT
    os.makedirs(os.path.dirname(os.path.realpath(out)), exist_ok=True)
    atomic_write(out, "\n".join(p for _, p in found.values()) + "\n")
    print(f"Wrote {len(found)} Zscaler certificate(s) to {out}")
    print("Use in a container, for example:")
    print(f'  docker run -v "{out}":/usr/local/share/ca-certificates/zscaler.crt:ro IMAGE sh -c "update-ca-certificates && ..."')
    print("  Dockerfile: COPY zscaler-ca.pem /usr/local/share/ca-certificates/zscaler.crt && RUN update-ca-certificates")
    return 0


def cmd_fingerprints(a):
    need_tools()
    pat = re.compile(OPTS.pattern, re.I)
    seen, lines = set(), []
    for fp, der, _, src in source_certs():
        if fp in seen:
            continue
        seen.add(fp)
        subj, exp = cert_info(der)
        if subj and pat.search(subj):
            lines.append((f"{fp}  # {' '.join(subj.split())} [{src}]" + (" [EXPIRED]" if exp else ""), exp))
    text = "# Review each certificate against the Zscaler admin portal, then keep the ones you trust.\n" + \
           "".join(l + "\n" for l, e in lines if not (a.write and e))
    if a.write:
        target = OPTS.allowlist or ALLOWLISTS[0]
        if os.path.exists(target):
            print(f"Refusing to overwrite existing {target}", file=sys.stderr)
            return 1
        os.makedirs(os.path.dirname(target), exist_ok=True)
        atomic_write(target, text)
        print(f"Wrote {target}; review it.")
    print(text, end="")
    return 0


def sync_candidates(a, mode_fix):
    cand = []
    log("INFO", "Looking for bundles users point their tools at...")
    user = collect_user_bundles()
    cand += user
    certifi = discover_certifi()
    for p in SYSTEM_BUNDLES:
        if os.path.isfile(p):
            cand.append(p)
    cand += certifi
    log("INFO", f"Candidates: {len(user)} configured, {len(certifi)} certifi (before de-duplication).")
    if a.deep_scan or a.roots:
        roots = [os.path.expanduser(r) for r in a.roots] or [HOME, "/opt"]
        log("INFO", "Deep scan of: " + ", ".join(roots))
        cand += deep_scan(roots)
    return cand


def cmd_sync(a):
    need_tools()
    rotate_log()
    fix = a.mode.lower() == "fix"
    globals()["_errors"] = 0
    log("INFO", f"Starting Zscaler CA bundle sync in [{a.mode.lower()}] mode (run {RUN_ID}).")
    found, expired, absent, allowed = zscaler_certs()
    if allowed:
        log("INFO", "Trust anchor: fingerprint allowlist.")
    else:
        log("WARN", f"No fingerprint allowlist: trusting trust-source certs whose subject matches '{OPTS.pattern}'. "
                    "Run the 'fingerprints' command to create one.")
    if absent:
        log("WARN", f"{len(absent)} allowlisted fingerprint(s) not found: {', '.join(absent)}")
    if expired:
        log("WARN", f"Ignored {expired} expired Zscaler certificate(s).")
    if not found:
        log("ERROR", "No valid Zscaler certificates found" + (" matching the fingerprint allowlist." if allowed else
                                                              f" matching '{OPTS.pattern}'."))
        write_status(sync_result="NO_ZSCALER_CERT", sync_mode=a.mode.lower(), **stamp("sync"))
        return 1
    log("INFO", f"Found {len(found)} Zscaler certificate(s):")
    for fp, (s, _) in found.items():
        log("INFO", f"  - [{fp}] {s}")

    paths, seen = [], set()
    for p in sync_candidates(a, fix):
        rp = os.path.realpath(p)
        if rp in seen or not os.path.isfile(rp):
            continue
        seen.add(rp)
        why = protected_reason(p) or protected_reason(rp)
        if why:
            log("INFO", f"[SKIP] Not touching file {why}: {rp}")
            continue
        why = project_reason(rp)
        if why:
            log("INFO", f"[SKIP] Project file {why}; not modified (use --allow-project-files to override): {rp}")
            continue
        paths.append(rp)
    paths.sort()
    log("INFO", f"Discovered {len(paths)} unique candidate file(s).")

    missing_n = updated_n = 0
    for bp in paths:
        try:
            if os.path.getsize(bp) > MAX_BUNDLE_BYTES:
                log("INFO", f"[SKIP] Too large to be a CA bundle: {bp}")
                continue
            content = open(bp, encoding="utf-8", errors="replace").read()
        except Exception as e:
            log("ERROR", f"Failed reading '{bp}': {e}")
            globals()["_errors"] += 1
            continue
        parsed = parse_pem(content)
        existing = {fp for fp, _, _ in parsed}
        if not existing:
            log("INFO", f"[SKIP] No PEM certificates: {bp}")
            continue
        if "PRIVATE KEY" in content:
            log("INFO", f"[SKIP] Contains a private key (client identity, not a trust bundle): {bp}")
            continue
        if len(parsed) < LARGE_BUNDLE:
            leaf = sum(1 for _, der, _ in parsed if not is_ca(der))
            if leaf:
                log("INFO", f"[SKIP] Contains {leaf} non-CA (leaf) cert(s); not a trust bundle: {bp}")
                continue
        missing = [(fp, s, pem) for fp, (s, pem) in found.items() if fp not in existing]
        if not missing:
            log("INFO", f"[OK] Already contains Zscaler chain: {bp}")
            continue
        missing_n += 1
        log("WARN", f"[MISSING {len(missing)}] {bp} (SHA256: {', '.join(m[0] for m in missing)})")
        if not fix:
            continue
        if not (os.access(bp, os.W_OK) and os.access(os.path.dirname(bp), os.W_OK)):
            log("WARN", f"[NO-WRITE] Not writable by this user (needs admin rights), left unchanged: {bp}")
            continue
        try:
            before = sha256_file(bp)
            backup = backup_file(bp)
            adds = "".join(f"# Added by ZscalerCaSync ({RUN_ID}): {s} [{fp}]\n{pem}\n" for fp, s, pem in missing)
            atomic_write(bp, content + ("" if content.endswith("\n") else "\n") + adds)
            updated_n += 1
            journal_append(action="append-certs", path=bp, backup=backup, sha_before=before,
                           sha_after=sha256_file(bp), certs=[m[0] for m in missing])
            log("CHANGE", f"[FIXED] Backed up to '{backup}' and appended {len(missing)} cert(s) to '{bp}'")
        except Exception as e:
            log("ERROR", f"Could not fix '{bp}': {e}")
            globals()["_errors"] += 1
    if not a.no_java:
        jm, ju = process_java(found, fix)
        missing_n += jm
        updated_n += ju
    errs = globals()["_errors"]
    res = f"ERRORS:{errs}" if errs else (f"MISSING:{missing_n - updated_n}" if missing_n - updated_n > 0 else "OK")
    write_status(sync_result=res, sync_mode=a.mode.lower(), sync_missing=missing_n, sync_updated=updated_n,
                 sync_errors=errs, **stamp("sync"))
    if fix:
        prune_backups(a.keep_days)
    log("INFO", f"Summary -> Mode: {a.mode.lower()} | Bundles with missing certs: {missing_n} | "
                f"Bundles updated: {updated_n} | Log: {LOG_PATH}")
    return 4 if errs else 0


def prune_backups(keep_days):
    """Delete old backup runs, but never the backup of a file that is still in its changed state."""
    protect = set()
    latest = {}
    for e in live_changes(read_journal()):
        latest[e["path"]] = e
    for e in latest.values():
        if e.get("backup") and sha256_file(e["path"]) == e.get("sha_after"):
            protect.add(os.path.dirname(e["backup"]))
    cutoff, removed = time.time() - keep_days * 86400, 0
    if os.path.isdir(BACKUP_DIR):
        for n in sorted(os.listdir(BACKUP_DIR)):
            full = os.path.join(BACKUP_DIR, n)
            if os.path.isdir(full) and full not in protect and os.path.getmtime(full) < cutoff:
                shutil.rmtree(full, ignore_errors=True)
                removed += 1
    if removed:
        log("INFO", f"Pruned {removed} backup run(s) older than {keep_days} days ({len(protect)} kept: only backup of a changed file).")


def write_block(path, block):
    """Insert/replace the marked block in path, atomically, with backup + journal."""
    exists = os.path.exists(path)
    text = open(path, encoding="utf-8").read() if exists else ""
    pat = re.compile(re.escape(ENV_START) + r".*?" + re.escape(ENV_END) + r"\n?", re.S)
    if pat.search(text):
        new, action = pat.sub(lambda m: block + "\n", text, count=1), "Updated"
    else:
        sep = "" if not text else ("\n" if text.endswith("\n") else "\n\n")
        new, action = text + sep + block + "\n", "Appended"
    if exists and new == text:
        return "Unchanged"
    real = os.path.realpath(path)
    before = sha256_file(real) if exists else None
    backup = backup_file(real) if exists else None
    atomic_write(real, new)
    journal_append(action="rc-block", path=real, backup=backup, sha_before=before,
                   sha_after=sha256_file(real), created=not exists)
    return action


def env_conflict(var):
    if var == "CURL_CA_BUNDLE" and any(re.match(r"^\s*(--?)?cacert", l) for l in read_lines(os.path.join(HOME, ".curlrc"))):
        return "~/.curlrc sets cacert"
    if var == "GIT_SSL_CAINFO" and git_global("http.sslCAInfo"):
        return "git config http.sslCAInfo is set"
    if var == "PIP_CERT" and any(re.match(r"^\s*cert\s*=", l) for pc in PIP_CONFS for l in read_lines(pc)):
        return "pip.conf sets cert"
    return ""


def cmd_env(a):
    bundle = a.bundle or DEFAULT_BUNDLE
    body = ("# Generated by ZscalerCaSync. Do not edit; re-created by 'zscaler_ca_sync.py env --write'.\n"
            "# Variables you already set (earlier files, shell profile, tool configs) are never overridden.\n"
            f'[ -r "{bundle}" ] || return 0\n')
    for v in ENV_VARS:
        why = env_conflict(v)
        body += f"# {v} not set: {why}\n" if why else f': ${{{v}:="{bundle}"}}; export {v}\n'
    loader = f'{ENV_START}\n[ -r "{ENV_SH}" ] && . "{ENV_SH}"\n{ENV_END}'
    if not a.write:
        print(f"# --- loader (added to {', '.join('~/' + f for f in LOADER_FILES)}) ---\n{loader}\n# --- {ENV_SH} ---\n{body}", end="")
        return 0
    os.makedirs(DATA_DIR, exist_ok=True)
    atomic_write(ENV_SH, body)
    targets = [os.path.join(HOME, f) for f in LOADER_FILES if os.path.exists(os.path.join(HOME, f))]
    if not targets:
        targets = [os.path.join(HOME, ".profile")]
    done = 0
    for t in targets:
        if os.path.islink(t) and not a.follow_symlink:
            log("WARN", f"env: {t} is a symlink (dotfiles repo?); not modified. Add this yourself or use --follow-symlink:\n{loader}")
            continue
        res = write_block(t, loader)
        log("INFO", f"env: {res} loader block in {t} (undo with: restore --last)")
        done += 1
    return 0


def cmd_restore(a):
    entries = read_journal()
    changes = live_changes(entries)
    if a.list:
        if not changes:
            print("Nothing to restore: no recorded changes.")
        runs = {}
        for e in changes:
            runs.setdefault(e["run"], []).append(e)
        for run, items in runs.items():
            print(f"Run {run} ({items[0]['ts']}): {len(items)} change(s)")
            for e in items:
                print(f"    {e['action']:<13} {e['path']}")
        return 0
    if a.run:
        sel = [e for e in changes if e["run"] == a.run]
    elif a.last:
        sel = [e for e in changes if changes and e["run"] == changes[-1]["run"]]
    elif a.file:
        real = os.path.realpath(a.file)
        sel = [e for e in changes if e["path"] == real][-1:]
    else:
        print("restore needs --list, --last, --run ID or --file PATH", file=sys.stderr)
        return 1
    if not sel:
        print("No matching recorded change to restore (see 'restore --list').", file=sys.stderr)
        return 1
    failed = 0
    for e in reversed(sel):
        path, cur = e["path"], sha256_file(e["path"])
        if cur != e.get("sha_after") and not a.force:
            log("WARN", f"[SKIP] {path} changed after run {e['run']} (probably replaced by an update). Use --force to overwrite anyway.")
            failed += 1
            continue
        backup = e.get("backup")
        if backup and (not os.path.isfile(backup) or (sha256_file(backup) != e.get("sha_before") and not a.force)):
            log("ERROR", f"Backup missing or altered, not restoring {path}: {backup}")
            failed += 1
            continue
        if not backup and not e.get("created"):
            log("ERROR", f"No backup recorded for {path}")
            failed += 1
            continue
        if a.dry_run:
            log("INFO", f"[DRY-RUN] Would restore {path} from {backup or '(delete: file was created by this tool)'}")
            continue
        try:
            if backup:
                tmp = tempfile.mkdtemp(dir=os.path.dirname(path), prefix=".zcs.")
                try:
                    staged = os.path.join(tmp, "restore")
                    shutil.copy2(backup, staged)
                    os.replace(staged, path)
                finally:
                    shutil.rmtree(tmp, ignore_errors=True)
            else:
                os.remove(path)
            journal_append(action="restore", restores=e["id"], path=path, backup=None, sha_before=cur,
                           sha_after=sha256_file(path))
            log("CHANGE", f"[RESTORED] {path} (undid {e['action']} from run {e['run']})")
        except Exception as ex:
            log("ERROR", f"Could not restore {path}: {ex}")
            failed += 1
    return 4 if failed else 0


UNIT_DIR = os.path.join(XDG_CONFIG, "systemd/user")


def cmd_schedule(a):
    script = os.path.realpath(__file__)
    py = sys.executable or "python3"
    svc = ("[Unit]\nDescription=Keep Zscaler CA certs in developer CA bundles\n\n[Service]\nType=oneshot\n"
           f"ExecStart=/bin/sh -c '\"{py}\" \"{script}\" build --quiet; \"{py}\" \"{script}\" sync --mode fix --quiet'\n")
    tmr = ("[Unit]\nDescription=Daily Zscaler CA bundle check\n\n[Timer]\nOnCalendar=daily\nRandomizedDelaySec=1h\n"
           "Persistent=true\nOnBootSec=5min\n\n[Install]\nWantedBy=timers.target\n")
    if a.remove:
        subprocess.run(["systemctl", "--user", "disable", "--now", "zscaler-ca-sync.timer"], capture_output=True)
        for n in ("zscaler-ca-sync.service", "zscaler-ca-sync.timer"):
            try:
                os.remove(os.path.join(UNIT_DIR, n))
            except OSError:
                pass
        print("Timer removed.")
        return 0
    if not a.install:
        print(f"# {UNIT_DIR}/zscaler-ca-sync.service\n{svc}\n# {UNIT_DIR}/zscaler-ca-sync.timer\n{tmr}")
        print("Install with: zscaler_ca_sync.py schedule --install")
        return 0
    os.makedirs(UNIT_DIR, exist_ok=True)
    atomic_write(os.path.join(UNIT_DIR, "zscaler-ca-sync.service"), svc)
    atomic_write(os.path.join(UNIT_DIR, "zscaler-ca-sync.timer"), tmr)
    r = subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True)
    r2 = subprocess.run(["systemctl", "--user", "enable", "--now", "zscaler-ca-sync.timer"], capture_output=True, text=True)
    if r2.returncode != 0:
        print("Unit files written, but systemctl --user could not enable the timer "
              f"({(r2.stderr or '').strip()}). Run: systemctl --user enable --now zscaler-ca-sync.timer", file=sys.stderr)
        return 1
    print("Timer installed: runs daily. Check with: systemctl --user list-timers zscaler-ca-sync.timer")
    return 0


def cmd_status(a):
    try:
        print(open(STATUS_PATH).read(), end="")
    except OSError:
        print("No status yet (the tool has not run).")
    return 0


# ---------------------------------------------------------------------------
def main():
    global QUIET
    ap = argparse.ArgumentParser(prog="zscaler_ca_sync.py", description=__doc__.split("\n\n")[0])
    ap.add_argument("--version", action="version", version=VERSION)
    sub = ap.add_subparsers(dest="cmd")

    def common(p, trust=True):
        p.add_argument("--quiet", action="store_true", help="log to file only")
        if trust:
            p.add_argument("--pattern", default="Zscaler", help="regex matched against cert subjects (default Zscaler)")
            p.add_argument("--allowlist", help="file of SHA-256 fingerprints to trust "
                                               f"(default {ALLOWLISTS[0]} or {ALLOWLISTS[1]})")
            p.add_argument("--trust-source", action="append", default=[], metavar="PATH",
                           help="extra file or directory holding Zscaler certs (repeatable); "
                                "replaces the default system locations when given")

    b = sub.add_parser("build", help="build the combined bundle")
    common(b)
    b.add_argument("--output")
    b.add_argument("--base")
    b.add_argument("--apply-env", action="store_true")
    s = sub.add_parser("sync", help="scan or fix bundles")
    common(s)
    s.add_argument("--mode", default="scan", choices=["scan", "fix", "Scan", "Fix"])
    s.add_argument("--keep-days", type=int, default=30)
    s.add_argument("--deep-scan", action="store_true", help="also search $HOME and /opt for bundle-like files")
    s.add_argument("--allow-project-files", action="store_true", help="also modify bundles inside git repos / Docker contexts")
    s.add_argument("--no-java", action="store_true")
    s.add_argument("roots", nargs="*", help="directories to deep-scan (implies --deep-scan)")
    e = sub.add_parser("env", help="set up the shell loader")
    common(e, trust=False)
    e.add_argument("--write", action="store_true")
    e.add_argument("--bundle")
    e.add_argument("--follow-symlink", action="store_true")
    r = sub.add_parser("restore", help="undo recorded changes")
    common(r, trust=False)
    g = r.add_mutually_exclusive_group()
    g.add_argument("--list", action="store_true")
    g.add_argument("--last", action="store_true")
    g.add_argument("--run")
    g.add_argument("--file")
    r.add_argument("--dry-run", action="store_true")
    r.add_argument("--force", action="store_true")
    x = sub.add_parser("export", help="Zscaler certs only, for Docker")
    common(x)
    x.add_argument("--output")
    f = sub.add_parser("fingerprints", help="list/save fingerprints")
    common(f)
    f.add_argument("--write", action="store_true")
    sc = sub.add_parser("schedule", help="systemd user timer")
    common(sc, trust=False)
    sc.add_argument("--install", action="store_true")
    sc.add_argument("--remove", action="store_true")
    st = sub.add_parser("status", help="print status.env")
    common(st, trust=False)

    a = ap.parse_args()
    if not a.cmd:
        ap.print_help()
        return 0
    QUIET = getattr(a, "quiet", False)
    OPTS.pattern = getattr(a, "pattern", "Zscaler")
    OPTS.allowlist = getattr(a, "allowlist", None)
    OPTS.trust_source = getattr(a, "trust_source", [])
    OPTS.allow_project = getattr(a, "allow_project_files", False)
    os.makedirs(STATE_DIR, exist_ok=True)
    fn = {"build": cmd_build, "sync": cmd_sync, "env": cmd_env, "restore": cmd_restore, "export": cmd_export,
          "fingerprints": cmd_fingerprints, "schedule": cmd_schedule, "status": cmd_status}[a.cmd]
    if a.cmd == "restore":
        QUIET = QUIET or False
    return fn(a)


if __name__ == "__main__":
    sys.exit(main() or 0)
