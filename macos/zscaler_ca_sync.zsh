#!/usr/bin/env zsh
#
# Unified macOS Zscaler CA bundle manager (revised)
#   build : Build/refresh combined PEM bundle (stable base + Keychain Zscaler certs)
#   sync  : Scan or Fix individual CA bundles (venvs, Homebrew, certifi, env vars)
#   env   : Print or configure ~/.zshenv environment variables
#   hook  : Print or configure ~/.zshrc wrappers for brew, pip, pip3, and uv
#
# Changes vs. original:
#   - Fix mode only modifies files made entirely of CA certs (no leaf certs, no private keys)
#   - All certificate logic lives in ONE embedded Python helper (no 4x duplication,
#     one process for the whole sync instead of one per bundle)
#   - Keychain pre-filter before spawning openssl; expired certs are ignored
#   - Atomic writes (temp file + rename) for bundles, .zshenv and .zshrc
#   - Backups of rc files before --write; backup retention for Fix mode
#   - build fails loudly (and writes nothing) if no Zscaler cert is found
#   - build base bundle is pinned (/etc/ssl/cert.pem), not "whichever python3 is first"
#   - zsh fixes: $0 in functions, silent `local` in loops, `always` cleanup block
#   - Hooks run build in the background, use emulate -L zsh, and only fire on
#     commands that actually install something
#   - env block covers Node, git, AWS CLI and cargo; optional --launchctl for GUI apps

set -euo pipefail
setopt typeset_silent

SCRIPT_SELF="${0:A}"
PROG="${SCRIPT_SELF:t}"
DEFAULT_BUNDLE="$HOME/Library/Application Support/ZscalerCaSync/zscaler-combined-ca.pem"
DEFAULT_BACKUP_DIR="$HOME/Library/Application Support/ZscalerCaSync/Backups"
DEFAULT_LOG_PATH="$HOME/Library/Logs/ZscalerCaSync/zscaler_ca_sync.log"
DEFAULT_BASE="/etc/ssl/cert.pem"
DEFAULT_PATTERN="Zscaler"
STATUS_PATH="$HOME/Library/Application Support/ZscalerCaSync/status.env"
MAX_LOG_BYTES=1048576
DEFAULT_KEEP_DAYS=30
JOURNAL_PATH="$HOME/Library/Application Support/ZscalerCaSync/journal.jsonl"
ALLOWLIST_PATH="$HOME/Library/Application Support/ZscalerCaSync/trusted_fingerprints.txt"
ENV_SH="$HOME/Library/Application Support/ZscalerCaSync/env.sh"
DEFAULT_EXPORT="$HOME/Library/Application Support/ZscalerCaSync/zscaler-ca.pem"
ALLOW_PROJECT=0
JAVA_ON=1
BACKUP_DIR=""

ENV_MARK_START="# >>> ZscalerCaSync env >>>"
ENV_MARK_END="# <<< ZscalerCaSync env <<<"
HOOK_MARK_START="# >>> ZscalerCaSync hooks >>>"
HOOK_MARK_END="# <<< ZscalerCaSync hooks <<<"
ENV_VARS=(SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE PIP_CERT
          NODE_EXTRA_CA_CERTS GIT_SSL_CAINFO AWS_CA_BUNDLE CARGO_HTTP_CAINFO)

LOG_PATH=""
RUN_ID=""
QUIET=0

# ---------------------------------------------------------------------------
# Embedded Python helper: all certificate parsing / matching / writing
# ---------------------------------------------------------------------------
IFS= read -r -d '' PYLIB <<'PY' || true
import base64, glob, hashlib, json, os, re, shutil, subprocess, sys, tempfile, time

PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)
HOME = os.path.expanduser("~")
KC_ROOTS = "/System/Library/Keychains/SystemRootCertificates.keychain"
KC_SYSTEM = "/Library/Keychains/System.keychain"
KC_LOGIN = os.path.join(HOME, "Library/Keychains/login.keychain-db")
KEYCHAINS = [KC_ROOTS, KC_SYSTEM, KC_LOGIN]
MAX_BUNDLE_BYTES = 5_000_000
LARGE_BUNDLE = 50  # bundles this big are assumed to be trust stores; skip per-cert CA checks
CHANGE_ACTIONS = ("append-certs", "rc-block", "java-import")


def env(name, default=""):
    return os.environ.get(name, default)


def parse_pem(text):
    """Return [(sha256_fp, der_bytes, normalized_b64)] for every cert in text."""
    out = []
    for block in PEM_RE.findall(text):
        b64 = "".join(l.strip() for l in block.splitlines() if not l.startswith("-----"))
        if not b64:
            continue
        try:
            der = base64.b64decode(b64)
        except Exception:
            continue
        out.append((hashlib.sha256(der).hexdigest().upper(), der,
                    base64.b64encode(der).decode()))
    return out


def wrap_pem(b64):
    body = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


def cert_info(der):
    """Return (subject or None, expired) using a single openssl call."""
    try:
        p = subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-noout", "-subject", "-checkend", "0"],
            input=der, capture_output=True, timeout=15)
    except Exception:
        return None, False
    out = p.stdout.decode("utf-8", "replace")
    subj = next((l for l in out.splitlines() if l.startswith("subject")), "").strip()
    return (subj or None), ("will expire" in out)


# ---------------------------------------------------------------------------
# Where we must not write
# ---------------------------------------------------------------------------
# Signed / SIP-protected locations: modifying files here breaks code signatures or is blocked.
PROTECTED_SUFFIXES = (".app", ".appex", ".framework", ".xpc", ".plugin", ".prefpane", ".kext", ".saver")
PROTECTED_PREFIXES = ("/System/", "/Applications/", "/usr/lib/", "/usr/bin/", "/bin/", "/sbin/")
# Installed copies of tools: editing these never dirties a project, even inside a repo.
INSTALLED_MARKERS = ("/site-packages/", "/dist-packages/", "/Cellar/", "/.pyenv/versions/",
                     "/.sdkman/", "/miniconda3/", "/miniforge3/", "/anaconda3/", "/pipx/venvs/",
                     "/.local/share/uv/", "/.jenv/", "/.asdf/", "/.gradle/jdks/")
DOCKER_FILE_RE = re.compile(
    r"^(dockerfile.*|containerfile.*|\.dockerignore|(docker-)?compose(\.[\w-]+)?\.ya?ml)$")


def protected_reason(path):
    """Return a short reason string if path lies inside a signed bundle or system area."""
    for pre in PROTECTED_PREFIXES:
        if path.startswith(pre):
            return f"inside protected system location {pre}"
    for part in path.split("/"):
        low = part.lower()
        if any(low.endswith(suf) and len(low) > len(suf) for suf in PROTECTED_SUFFIXES):
            return f"inside signed bundle '{part}'"
    return None


def project_reason(path):
    """A file inside a developer's git work tree or Docker build context is project content:
    changing it dirties the repo or bakes a corporate CA into an image. Skip unless it is an
    installed copy of a tool (site-packages, Cellar, ...) or the caller opted in."""
    if env("ZCS_ALLOW_PROJECT") == "1":
        return None
    if any(m in path for m in INSTALLED_MARKERS):
        return None
    return _dir_project_reason(os.path.dirname(path))


_dir_cache = {}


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


_ca_cache = {}


def is_ca(der):
    """True if the cert is a CA (basicConstraints CA:TRUE, or a v1 self-signed root).
    Fails closed: if openssl cannot parse it, it is treated as not-a-CA."""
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
            else:  # no extension: only accept self-signed (v1 roots)
                subj = next((l.split(":", 1)[1].strip() for l in text.splitlines()
                             if l.strip().startswith("Subject:")), None)
                iss = next((l.split(":", 1)[1].strip() for l in text.splitlines()
                            if l.strip().startswith("Issuer:")), None)
                res = bool(subj) and subj == iss
        except Exception:
            res = False
        _ca_cache[key] = res
    return _ca_cache[key]


# ---------------------------------------------------------------------------
# Files, journal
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


def journal_append(**entry):
    jp = env("ZCS_JOURNAL")
    if not jp:
        return None
    entry.setdefault("id", os.urandom(4).hex())
    entry["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    entry["run"] = env("ZCS_RUN_ID")
    os.makedirs(os.path.dirname(jp), exist_ok=True)
    with open(jp, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")
    return entry["id"]


def read_journal():
    jp, out = env("ZCS_JOURNAL"), []
    if jp and os.path.isfile(jp):
        with open(jp, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
    return out


def live_changes(entries):
    """Journal changes that have not been restored yet, oldest first."""
    restored = {e.get("restores") for e in entries if e.get("action") == "restore"}
    return [e for e in entries if e.get("action") in CHANGE_ACTIONS and e.get("id") not in restored]


def backup_file(path, backup_dir, run_id):
    run_dir = os.path.join(backup_dir, run_id or "manual")
    os.makedirs(run_dir, exist_ok=True)
    dest = os.path.join(run_dir, os.path.realpath(path).replace("/", "_"))
    shutil.copy2(path, dest)
    return dest


# ---------------------------------------------------------------------------
# Finding the Zscaler certificates (trust anchor)
# ---------------------------------------------------------------------------
def load_allowlist():
    """SHA-256 fingerprints (uppercase hex) from the allowlist file, or None if there is no file."""
    p = env("ZCS_ALLOWLIST")
    if not p or not os.path.isfile(p):
        return None
    fps = set()
    with open(p, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            tok = re.sub(r"[^0-9A-Fa-f]", "", line.split()[0])
            if len(tok) == 64:
                fps.add(tok.upper())
    return fps


def keychain_certs(paths=None, with_source=False):
    out = []
    for kc in (paths or KEYCHAINS):
        if not os.path.exists(kc):
            continue
        r = subprocess.run(["security", "find-certificate", "-a", "-p", kc],
                           capture_output=True, text=True)
        if r.returncode == 0 and r.stdout:
            for fp, der, b64 in parse_pem(r.stdout):
                out.append((fp, der, b64, os.path.basename(kc)) if with_source else (fp, der, b64))
    return out


def zscaler_certs(pattern_src):
    """Return (found {fp: (subject, pem)}, expired_skipped, absent_allowlisted, used_allowlist).
    With an allowlist the SHA-256 fingerprint is the only test; otherwise the subject must match
    the pattern. Expired certificates are never returned."""
    allow = load_allowlist()
    pat = re.compile(pattern_src, re.I)
    literal = (pattern_src.lower().encode()
               if allow is None and re.fullmatch(r"[\w .-]+", pattern_src) else None)
    found, expired_skipped, seen = {}, 0, set()
    # Without an allowlist a name match is the only evidence, so the user-writable login keychain
    # (anyone can add a cert called "Zscaler" there) is not consulted.
    for fp, der, b64 in keychain_certs(None if allow is not None else [KC_ROOTS, KC_SYSTEM]):
        if fp in seen:
            continue
        seen.add(fp)
        if allow is not None:
            if fp not in allow:
                continue
        elif literal and literal not in der.lower():
            continue
        subj, expired = cert_info(der)
        if subj is None:
            subj = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in der.decode("latin1"))
        if allow is None and not pat.search(subj):
            continue
        if expired:
            expired_skipped += 1
            continue
        found[fp] = (" ".join(subj.split()), wrap_pem(b64))
    absent = sorted(allow - seen) if allow is not None else []
    return found, expired_skipped, absent, allow is not None


# ---------------------------------------------------------------------------
# build / export / fingerprints
# ---------------------------------------------------------------------------
def cmd_build(base, out, pattern, extra_list, enterprise):
    found, expired, absent, allowed = zscaler_certs(pattern)
    if expired:
        print(f"Note: ignored {expired} expired certificate(s).", file=sys.stderr)
    if absent:
        print(f"Note: {len(absent)} allowlisted fingerprint(s) are not in any keychain: "
              + ", ".join(absent), file=sys.stderr)
    if not allowed:
        print(f"Note: no fingerprint allowlist at '{env('ZCS_ALLOWLIST')}'; trusting any keychain "
              f"certificate whose subject matches '{pattern}'.", file=sys.stderr)
    if not found:
        why = "in the fingerprint allowlist" if allowed else f"matching '{pattern}'"
        print(f"Error: no valid certificates {why} found in macOS Keychains; bundle NOT written.",
              file=sys.stderr)
        return 2
    with open(base, "r", encoding="utf-8", errors="replace") as f:
        base_certs = parse_pem(f.read())
    seen, merged, added = set(), [], 0
    for fp, _, b64 in base_certs:
        if fp not in seen:
            seen.add(fp)
            merged.append(wrap_pem(b64))
    for fp, (subj, pem) in found.items():
        if fp in seen:
            continue
        seen.add(fp)
        merged.append(f"# Zscaler cert from macOS Keychain: {subj} [{fp}]\n{pem}")
        added += 1
        print(f"Added Zscaler cert: {subj} [{fp}]")

    # Bundles the developer already points their tools at: merge their CAs so that pointing a
    # tool at the combined bundle never removes trust it had before.
    user_added = 0
    out_real = os.path.realpath(out)
    if extra_list and os.path.isfile(extra_list):
        with open(extra_list, encoding="utf-8", errors="replace") as f:
            paths = sorted({os.path.realpath(l.strip()) for l in f if l.strip()})
        for p in paths:
            if p == out_real or not os.path.isfile(p):
                continue
            try:
                if os.path.getsize(p) > MAX_BUNDLE_BYTES:
                    continue
                with open(p, "r", encoding="utf-8", errors="replace") as f:
                    text = f.read()
            except OSError:
                continue
            if "PRIVATE KEY" in text:
                continue
            parsed = parse_pem(text)
            small = len(parsed) < LARGE_BUNDLE
            n = 0
            for fp, der, b64 in parsed:
                if fp in seen:
                    continue
                if small and (not is_ca(der) or cert_info(der)[1]):
                    continue
                seen.add(fp)
                merged.append((f"# Merged from your bundle {p}\n" if n == 0 else "") + wrap_pem(b64))
                n += 1
            if n:
                user_added += n
                print(f"Merged {n} CA cert(s) from your bundle {p}")

    ent = 0
    if enterprise == "1":
        for fp, der, b64 in keychain_certs([KC_SYSTEM]):
            if fp in seen or not is_ca(der) or cert_info(der)[1]:
                continue
            seen.add(fp)
            merged.append(f"# Enterprise CA from the System keychain [{fp}]\n{wrap_pem(b64)}")
            ent += 1
        print(f"Merged {ent} enterprise CA(s) from the System keychain")

    atomic_write(out, "\n".join(merged) + "\n")
    print(f"Wrote {len(merged)} cert(s) to {out} ({added} Zscaler, {user_added} from your bundles, "
          f"{ent} enterprise; base: {base})")
    return 0


def cmd_export(out, pattern):
    found, _, _, _ = zscaler_certs(pattern)
    if not found:
        print("Error: no valid Zscaler certificates found in macOS Keychains.", file=sys.stderr)
        return 2
    os.makedirs(os.path.dirname(os.path.realpath(out)), exist_ok=True)
    atomic_write(out, "\n".join(pem for _, pem in found.values()) + "\n")
    print(f"Wrote {len(found)} Zscaler certificate(s) to {out}")
    return 0


def cmd_fingerprints(pattern):
    pat = re.compile(pattern, re.I)
    seen = set()
    print("# Review each certificate, then save the fingerprints you trust to the allowlist file.")
    for fp, der, b64, src in keychain_certs(with_source=True):
        if fp in seen:
            continue
        seen.add(fp)
        subj, expired = cert_info(der)
        if not subj or not pat.search(subj):
            continue
        print(f"{fp}  # {' '.join(subj.split())} [{src}]{' [EXPIRED]' if expired else ''}")
    return 0


# ---------------------------------------------------------------------------
# Java truststores
# ---------------------------------------------------------------------------
JAVA_GLOBS = [
    "/Library/Java/JavaVirtualMachines/*/Contents/Home",
    "~/Library/Java/JavaVirtualMachines/*/Contents/Home",
    "/opt/homebrew/opt/openjdk*/libexec/openjdk.jdk/Contents/Home",
    "/usr/local/opt/openjdk*/libexec/openjdk.jdk/Contents/Home",
    "~/.sdkman/candidates/java/*",
    "~/.jenv/versions/*",
    "~/.asdf/installs/java/*",
    "~/.gradle/jdks/*",
    "~/.gradle/jdks/*/Contents/Home",
]


def java_truststores():
    homes = [h for h in [env("JAVA_HOME")] + env("ZCS_JAVA_HOMES").split(":") if h]
    for g in JAVA_GLOBS:
        homes.extend(glob.glob(os.path.expanduser(g)))
    seen, out = set(), []
    for h in homes:
        for ks_rel, kt_rels in (("lib/security/cacerts", ("bin/keytool",)),
                                ("jre/lib/security/cacerts", ("jre/bin/keytool", "bin/keytool"))):
            ks = os.path.join(h, ks_rel)
            if not os.path.isfile(ks):
                continue
            real = os.path.realpath(ks)
            if real not in seen:
                seen.add(real)
                kt = next((os.path.join(h, r) for r in kt_rels if os.access(os.path.join(h, r), os.X_OK)), None)
                out.append((h, real, kt))
            break
    return out


def keystore_fps(keytool, ks, pw):
    try:
        r = subprocess.run([keytool, "-list", "-rfc", "-keystore", ks, "-storepass", pw],
                           capture_output=True, timeout=120)
    except Exception as e:
        return None, str(e)
    if r.returncode != 0:
        return None, (r.stdout + r.stderr).decode("utf-8", "replace").strip()[-200:]
    return {fp for fp, _, _ in parse_pem(r.stdout.decode("utf-8", "replace"))}, ""


def process_java(found, mode, backup_dir, run_id, emit):
    """Check (and in fix mode repair) Java truststores. Returns (missing, updated)."""
    pw = env("ZCS_JAVA_STOREPASS", "changeit")
    missing_n = updated_n = 0
    for home, ks, kt in java_truststores():
        why = protected_reason(ks) or protected_reason(home)
        if why:
            emit("INFO", f"[SKIP] Not touching Java truststore {why}: {ks}")
            continue
        if not kt:
            emit("WARN", f"[JAVA-SKIP] No keytool found next to {home}; truststore left unchanged: {ks}")
            continue
        have, err = keystore_fps(kt, ks, pw)
        if have is None:
            emit("WARN", f"[JAVA-SKIP] Cannot read truststore (custom password?): {ks} ({err})")
            continue
        missing = [(fp, subj, pem) for fp, (subj, pem) in found.items() if fp not in have]
        if not missing:
            emit("INFO", f"[OK] Java truststore already contains Zscaler chain: {ks}")
            continue
        missing_n += 1
        emit("WARN", f"[MISSING {len(missing)}] Java truststore {ks} (SHA256: {', '.join(m[0] for m in missing)})")
        if mode != "fix":
            continue
        if not (os.access(ks, os.W_OK) and os.access(os.path.dirname(ks), os.W_OK)):
            emit("WARN", f"[NO-WRITE] Java truststore not writable by this user (needs admin rights), left unchanged: {ks}")
            continue
        tmpdir = tempfile.mkdtemp(dir=os.path.dirname(ks), prefix=".zcs.")
        try:
            sha_before = sha256_file(ks)
            backup = backup_file(ks, backup_dir, run_id)
            tmp_ks = os.path.join(tmpdir, "cacerts")
            shutil.copy2(ks, tmp_ks)
            for fp, subj, pem in missing:
                pem_path = os.path.join(tmpdir, fp[:16] + ".pem")
                with open(pem_path, "w") as f:
                    f.write(pem + "\n")
                r = subprocess.run([kt, "-importcert", "-noprompt", "-trustcacerts",
                                    "-alias", "zscaler-" + fp[:12].lower(), "-file", pem_path,
                                    "-keystore", tmp_ks, "-storepass", pw],
                                   capture_output=True, timeout=120)
                if r.returncode != 0:
                    raise RuntimeError("keytool import failed: "
                                       + (r.stdout + r.stderr).decode("utf-8", "replace").strip()[-200:])
            check, _ = keystore_fps(kt, tmp_ks, pw)
            if check is None or not all(fp in check for fp, _, _ in missing):
                raise RuntimeError("verification of the updated truststore failed")
            os.replace(tmp_ks, ks)
            try:
                journal_append(action="java-import", path=ks, backup=backup, sha_before=sha_before,
                               sha_after=sha256_file(ks), certs=[m[0] for m in missing])
            except Exception as e:
                emit("WARN", f"Changed '{ks}' but could not write the journal: {e}")
            updated_n += 1
            emit("CHANGE", f"[FIXED] Backed up to '{backup}' and imported {len(missing)} cert(s) into Java truststore '{ks}'")
        except Exception as e:
            emit("ERROR", f"Could not fix Java truststore '{ks}': {e}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
    return missing_n, updated_n


# ---------------------------------------------------------------------------
# sync
# ---------------------------------------------------------------------------
def cmd_sync(mode, pattern, backup_dir, run_id):
    def emit(level, msg):
        print(f"{level}\t{msg}", flush=True)

    found, expired, absent, allowed = zscaler_certs(pattern)
    if allowed:
        emit("INFO", f"Trust anchor: fingerprint allowlist {env('ZCS_ALLOWLIST')}.")
    else:
        emit("WARN", f"No fingerprint allowlist at '{env('ZCS_ALLOWLIST')}': trusting any keychain "
                     f"certificate whose subject matches '{pattern}'. Run the 'fingerprints' command to create one.")
    if absent:
        emit("WARN", f"{len(absent)} allowlisted fingerprint(s) not found in any keychain: " + ", ".join(absent))
    if expired:
        emit("WARN", f"Ignored {expired} expired Zscaler certificate(s).")
    if not found:
        emit("FATAL", "No valid Zscaler certificates found in macOS Keychains"
                      + (" matching the fingerprint allowlist." if allowed else f" matching '{pattern}'."))
        return 1
    emit("INFO", f"Found {len(found)} Zscaler certificate(s) in macOS Keychains:")
    for fp, (subj, _) in found.items():
        emit("INFO", f"  - [{fp}] {subj}")

    paths, seen = [], set()
    for line in sys.stdin:
        p = line.strip()
        if not p:
            continue
        rp = os.path.realpath(p)
        if rp in seen or not os.path.isfile(rp):
            continue
        seen.add(rp)
        # Check both the path as discovered and where it really lives (symlinks!)
        why = protected_reason(p) or protected_reason(rp)
        if why:
            emit("INFO", f"[SKIP] Not touching file {why}: {rp}")
            continue
        why = project_reason(rp)
        if why:
            emit("INFO", f"[SKIP] Project file {why}; not modified (use --allow-project-files to override): {rp}")
            continue
        paths.append(rp)
    paths.sort()
    emit("INFO", f"Discovered {len(paths)} unique candidate file(s).")

    missing_n = updated_n = 0
    for bp in paths:
        try:
            if os.path.getsize(bp) > MAX_BUNDLE_BYTES:
                emit("INFO", f"[SKIP] Too large to be a CA bundle: {bp}")
                continue
            with open(bp, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except Exception as e:
            emit("ERROR", f"Failed reading '{bp}': {e}")
            continue

        parsed = parse_pem(content)
        existing = {fp for fp, _, _ in parsed}
        if not existing:
            emit("INFO", f"[SKIP] No PEM certificates: {bp}")
            continue
        if "PRIVATE KEY" in content:
            emit("INFO", f"[SKIP] Contains a private key (client identity, not a trust bundle): {bp}")
            continue
        if len(parsed) < LARGE_BUNDLE:
            leaf = sum(1 for _, der, _ in parsed if not is_ca(der))
            if leaf:
                emit("INFO", f"[SKIP] Contains {leaf} non-CA (leaf) cert(s); not a trust bundle: {bp}")
                continue

        missing = [(fp, subj, pem) for fp, (subj, pem) in found.items() if fp not in existing]
        if not missing:
            emit("INFO", f"[OK] Already contains Zscaler chain: {bp}")
            continue

        missing_n += 1
        emit("WARN", f"[MISSING {len(missing)}] {bp} (SHA256: {', '.join(m[0] for m in missing)})")
        if mode != "fix":
            continue
        if not (os.access(bp, os.W_OK) and os.access(os.path.dirname(bp), os.W_OK)):
            emit("WARN", f"[NO-WRITE] Not writable by this user (needs admin rights), left unchanged: {bp}")
            continue
        try:
            sha_before = sha256_file(bp)
            backup = backup_file(bp, backup_dir, run_id)
            adds = "".join(f"# Added by ZscalerCaSync ({run_id}): {s} [{fp}]\n{pem}\n"
                           for fp, s, pem in missing)
            atomic_write(bp, content + ("" if content.endswith("\n") else "\n") + adds)
            updated_n += 1
            try:
                journal_append(action="append-certs", path=bp, backup=backup, sha_before=sha_before,
                               sha_after=sha256_file(bp), certs=[m[0] for m in missing])
            except Exception as e:
                emit("WARN", f"Changed '{bp}' but could not write the journal: {e}")
            emit("CHANGE", f"[FIXED] Backed up to '{backup}' and appended {len(missing)} cert(s) to '{bp}'")
        except Exception as e:
            emit("ERROR", f"Could not fix '{bp}': {e}")

    if env("ZCS_JAVA", "1") == "1":
        jm, ju = process_java(found, mode, backup_dir, run_id, emit)
        missing_n += jm
        updated_n += ju

    emit("SUMMARY", f"{missing_n}\t{updated_n}")
    return 0


# ---------------------------------------------------------------------------
# rc-file blocks, restore, prune
# ---------------------------------------------------------------------------
def cmd_block(path, start, end):
    """Insert/replace a marked block (read from stdin) in a file, atomically, with backup + journal."""
    block = sys.stdin.read().rstrip("\n")
    exists = os.path.exists(path)
    text = open(path, "r", encoding="utf-8").read() if exists else ""
    pat = re.compile(re.escape(start) + r".*?" + re.escape(end) + r"\n?", re.S)
    if pat.search(text):
        new, action = pat.sub(lambda m: block + "\n", text, count=1), "Updated"
    else:
        sep = ("" if not text else ("\n" if text.endswith("\n") else "\n\n"))
        new, action = text + sep + block + "\n", "Appended"
    if exists and new == text:
        print("Unchanged")
        return 0
    real = os.path.realpath(path)
    sha_before = sha256_file(real) if exists else None
    backup = backup_file(real, env("ZCS_BACKUP_DIR"), env("ZCS_RUN_ID")) if exists else None
    os.makedirs(os.path.dirname(real), exist_ok=True)
    atomic_write(real, new)
    journal_append(action="rc-block", path=real, backup=backup, sha_before=sha_before,
                   sha_after=sha256_file(real), created=not exists)
    print(action)
    return 0


def cmd_restore(argv):
    mode, value, dry, force = argv[0], argv[1], argv[2] == "1", argv[3] == "1"

    def emit(level, msg):
        print(f"{level}\t{msg}", flush=True)

    entries = read_journal()
    changes = live_changes(entries)
    if mode == "list":
        if not changes:
            emit("INFO", "Nothing to restore: no recorded changes.")
        runs = {}
        for e in changes:
            runs.setdefault(e["run"], []).append(e)
        for run, items in runs.items():
            emit("INFO", f"Run {run} ({items[0]['ts']}): {len(items)} change(s)")
            for e in items:
                emit("INFO", f"    {e['action']:<13} {e['path']}")
        emit("RESULT", "0")
        return 0
    if mode == "run":
        selected = [e for e in changes if e["run"] == value]
    elif mode == "last":
        selected = [e for e in changes if changes and e["run"] == changes[-1]["run"]]
    elif mode == "file":
        real = os.path.realpath(value)
        same = [e for e in changes if e["path"] == real]
        selected = same[-1:]
    else:
        selected = []
    if not selected:
        emit("WARN", "No matching recorded change to restore (see 'restore --list').")
        emit("RESULT", "1")
        return 1

    failed = 0
    for e in reversed(selected):
        path, cur = e["path"], sha256_file(e["path"])
        if cur != e.get("sha_after") and not force:
            emit("WARN", f"[SKIP] {path} changed after run {e['run']} (it was probably replaced by an update). "
                         f"Use --force to overwrite it anyway.")
            failed += 1
            continue
        backup = e.get("backup")
        if backup:
            if sha256_file(backup) != e.get("sha_before") and not force:
                emit("ERROR", f"Backup missing or altered, not restoring {path}: {backup}")
                failed += 1
                continue
            if not os.path.isfile(backup):
                emit("ERROR", f"Backup missing, cannot restore {path}: {backup}")
                failed += 1
                continue
        elif not e.get("created"):
            emit("ERROR", f"No backup recorded for {path}")
            failed += 1
            continue
        if dry:
            emit("INFO", f"[DRY-RUN] Would restore {path} from {backup or '(delete: file was created by this tool)'}")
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
            journal_append(action="restore", restores=e["id"], path=path, backup=None,
                           sha_before=cur, sha_after=sha256_file(path))
            emit("CHANGE", f"[RESTORED] {path} (undid {e['action']} from run {e['run']})")
        except Exception as ex:
            emit("ERROR", f"Could not restore {path}: {ex}")
            failed += 1
    emit("RESULT", "4" if failed else "0")
    return 0


def cmd_prune(backup_dir, keep_days):
    """Delete old backup runs, but never the backup of a file that is still in its changed state."""
    def emit(level, msg):
        print(f"{level}\t{msg}", flush=True)

    latest = {}
    for e in live_changes(read_journal()):
        latest[e["path"]] = e
    protect = set()
    for e in latest.values():
        if e.get("backup") and sha256_file(e["path"]) == e.get("sha_after"):
            protect.add(os.path.dirname(e["backup"]))
    cutoff = time.time() - keep_days * 86400
    removed = 0
    if os.path.isdir(backup_dir):
        for name in sorted(os.listdir(backup_dir)):
            full = os.path.join(backup_dir, name)
            if os.path.isdir(full) and full not in protect and os.path.getmtime(full) < cutoff:
                shutil.rmtree(full, ignore_errors=True)
                removed += 1
    if removed:
        emit("INFO", f"Pruned {removed} backup run(s) older than {keep_days} days "
                     f"({len(protect)} kept because they hold the only backup of a changed file).")
    return 0


def main():
    a = sys.argv[1:]
    c = a[0] if a else ""
    if c == "build":
        return cmd_build(*a[1:6])
    if c == "sync":
        return cmd_sync(a[1], a[2], a[3], a[4])
    if c == "block":
        return cmd_block(*a[1:4])
    if c == "restore":
        return cmd_restore(a[1:5])
    if c == "prune":
        return cmd_prune(a[1], int(a[2]))
    if c == "fingerprints":
        return cmd_fingerprints(a[1])
    if c == "export":
        return cmd_export(a[1], a[2])
    print("unknown helper command", file=sys.stderr)
    return 64


sys.exit(main() or 0)
PY

py() {
    ZCS_JOURNAL="$JOURNAL_PATH" ZCS_ALLOWLIST="$ALLOWLIST_PATH" ZCS_RUN_ID="$RUN_ID" \
    ZCS_BACKUP_DIR="${BACKUP_DIR:-$DEFAULT_BACKUP_DIR}" ZCS_ALLOW_PROJECT="$ALLOW_PROJECT" \
    ZCS_JAVA="$JAVA_ON" python3 -c "$PYLIB" "$@"
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
print_main_help() {
    cat <<EOF
Usage: $PROG <command> [options]

Commands:
  build   Build or refresh the combined PEM bundle (base bundle + Keychain Zscaler certs)
  sync    Scan or Fix individual CA bundles across paths, venvs, Homebrew, and env vars
  env     Show or write CA environment variable exports for ~/.zshenv
  hook    Show or write zsh wrapper functions for brew, pip, pip3, and uv
  restore Undo changes recorded in the journal (--list, --last, --run ID, --file PATH)
  export  Write only the Zscaler certs to a PEM (for Docker containers on this host)
  fingerprints
          List / save the SHA-256 fingerprints of the Zscaler certs to trust (allowlist)

Run '$PROG <command> --help' for command-specific options.
EOF
}

now_iso() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# write_status key=value ...  : merge keys into the machine-readable status file (read by Jamf EAs)
write_status() {
    local -A st
    local k v kv tmp
    mkdir -p "${STATUS_PATH:h}"
    if [[ -f "$STATUS_PATH" ]]; then
        while IFS='=' read -r k v || [[ -n "$k" ]]; do
            if [[ -n "$k" ]]; then st[$k]="$v"; fi
        done < "$STATUS_PATH"
    fi
    for kv in "$@"; do
        st[${kv%%=*}]="${kv#*=}"
    done
    tmp="$STATUS_PATH.tmp.$$"
    for k in ${(ko)st}; do
        print -r -- "$k=${st[$k]}"
    done > "$tmp"
    mv -f "$tmp" "$STATUS_PATH"
}

# rotate_log FILE : keep one previous generation once the log exceeds MAX_LOG_BYTES
rotate_log() {
    local f="$1" size
    [[ -f "$f" ]] || return 0
    size="$(wc -c < "$f" | tr -d ' ')"
    if (( size > MAX_LOG_BYTES )); then
        mv -f "$f" "$f.1"
    fi
}

record_build() {
    local rc="$1" res
    case "$rc" in
        0) res=OK ;;
        2) res=NO_ZSCALER_CERT ;;
        3) res=PREREQ_MISSING ;;
        *) res=ERROR ;;
    esac
    write_status "build_result=$res" "build_exit=$rc" "build_time=$(now_iso)" \
                 "build_epoch=$(date +%s)" "build_run=${RUN_ID:-none}"
}

prereq_fail() {
    mkdir -p "${DEFAULT_LOG_PATH:h}"
    printf '[%s] [prereq] [ERROR] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$1" >> "$DEFAULT_LOG_PATH"
    write_status build_result=PREREQ_MISSING sync_result=PREREQ_MISSING \
                 "build_time=$(now_iso)" "build_epoch=$(date +%s)" \
                 "sync_time=$(now_iso)" "sync_epoch=$(date +%s)" || true
    echo "Error: $1" >&2
    exit 3
}

require_tools() {
    local t
    for t in python3 openssl security; do
        command -v "$t" >/dev/null 2>&1 || prereq_fail "'$t' is required but not found."
    done
    # /usr/bin/python3 is a stub that pops an "install developer tools" dialog when CLT is absent.
    # Never execute it in that state.
    if [[ "$(command -v python3)" == /usr/bin/python3 ]] && ! xcode-select -p >/dev/null 2>&1; then
        prereq_fail "python3 is the Xcode Command Line Tools stub and CLT is not installed; install CLT or a real Python."
    fi
}

log_msg() {
    local level="$1" message="$2" ts line
    ts="$(date '+%Y-%m-%d %H:%M:%S')"
    line="[$ts] [$RUN_ID] [$level] $message"
    if [[ -n "$LOG_PATH" ]]; then
        printf '%s\n' "$line" >> "$LOG_PATH"
    fi
    if (( QUIET )); then
        return 0
    fi
    case "$level" in
        WARN)   printf '\033[33m%s\033[0m\n' "$line" >&2 ;;
        ERROR)  printf '\033[31m%s\033[0m\n' "$line" >&2 ;;
        CHANGE) printf '\033[32m%s\033[0m\n' "$line" ;;
        *)      printf '%s\n' "$line" ;;
    esac
}

# write_block FILE START END  (block on stdin)
write_block() {
    local file="$1" start="$2" end="$3" action
    action="$(py block "$file" "$start" "$end")"
    echo "$action block in $file (original backed up and recorded in the journal; undo with: $PROG restore --last)"
}

# Normalize a raw value from an rc file / npmrc and record it if it is a file.
record_bundle_path() {
    local out_file="$1" src_tag="$2" var_name="$3" v="$4"
    v="$(print -r -- "$v" | sed -E 's/[[:space:]]+#.*$//; s/^[[:space:]]+//; s/[[:space:]]+$//')"
    v="$(print -r -- "$v" | sed -E 's/^("[^"]*"|'"'"'[^'"'"']*'"'"'|[^;[:space:]]*).*$/\1/')"
    v="${v#[\"\']}"
    v="${v%[\"\']}"
    v="${v//\$\{HOME\}/$HOME}"
    v="${v//\$HOME/$HOME}"
    if [[ "$v" == "~/"* ]]; then
        v="$HOME/${v#\~/}"
    fi
    [[ -n "$v" ]] || return 0
    log_msg "INFO" "[$src_tag] $var_name = '$v'"
    if [[ -f "$v" ]]; then
        printf '%s\n' "$v" >> "$out_file"
    else
        log_msg "WARN" "[$src_tag] $var_name points to a missing or non-file path: '$v'"
    fi
}

# ---------------------------------------------------------------------------
# Shared: find the CA bundles the developer already points their tools at
# ---------------------------------------------------------------------------
# collect_user_bundles OUT_FILE : append paths from env vars, shell profiles, .npmrc, .curlrc,
# git config and pip config to OUT_FILE (and log what was found).
collect_user_bundles() {
    local env_file="$1" var_name rc_file line re cur_val v
    local -a ca_vars zsh_profiles
    ca_vars=(REQUESTS_CA_BUNDLE SSL_CERT_FILE CURL_CA_BUNDLE PIP_CERT CERT_PATH
             NODE_EXTRA_CA_CERTS npm_config_cafile GIT_SSL_CAINFO AWS_CA_BUNDLE CARGO_HTTP_CAINFO)
    zsh_profiles=("$HOME/.zshenv" "$HOME/.zprofile" "$HOME/.zshrc")

    for var_name in "${ca_vars[@]}"; do
        cur_val="${(P)var_name:-}"
        if [[ -n "$cur_val" ]]; then
            record_bundle_path "$env_file" "ENV process" "$var_name" "$cur_val"
        fi
        re="^[[:space:]]*(export[[:space:]]+)?${var_name}=(.+)\$"
        for rc_file in "${zsh_profiles[@]}"; do
            [[ -f "$rc_file" ]] || continue
            while IFS= read -r line || [[ -n "$line" ]]; do
                if [[ "$line" =~ $re ]]; then
                    record_bundle_path "$env_file" "ENV ${rc_file:t}" "$var_name" "${match[2]}"
                fi
            done < "$rc_file"
        done
    done

    if [[ -f "$HOME/.npmrc" ]]; then
        re='^[[:space:]]*cafile[[:space:]]*=[[:space:]]*(.+)$'
        while IFS= read -r line || [[ -n "$line" ]]; do
            if [[ "$line" =~ $re ]]; then
                record_bundle_path "$env_file" "NPMRC" "cafile" "${match[1]}"
            fi
        done < "$HOME/.npmrc"
    fi
    if [[ -f "$HOME/.curlrc" ]]; then
        re='^[[:space:]]*(--?)?cacert[[:space:]=]+"?([^"]+)"?[[:space:]]*$'
        while IFS= read -r line || [[ -n "$line" ]]; do
            if [[ "$line" =~ $re ]]; then
                record_bundle_path "$env_file" "CURLRC" "cacert" "${match[2]}"
            fi
        done < "$HOME/.curlrc"
    fi
    v="$(git config --global --get http.sslCAInfo 2>/dev/null || true)"
    [[ -n "$v" ]] && record_bundle_path "$env_file" "GITCONFIG" "http.sslCAInfo" "$v"
    for rc_file in "$HOME/.config/pip/pip.conf" "$HOME/.pip/pip.conf" \
                   "$HOME/Library/Application Support/pip/pip.conf"; do
        [[ -f "$rc_file" ]] || continue
        re='^[[:space:]]*cert[[:space:]]*=[[:space:]]*(.+)$'
        while IFS= read -r line || [[ -n "$line" ]]; do
            if [[ "$line" =~ $re ]]; then
                record_bundle_path "$env_file" "PIPCONF" "cert" "${match[1]}"
            fi
        done < "$rc_file"
    done
}

# run_helper_lines CMD...: run the Python helper and feed its "LEVEL<TAB>message" lines to the log.
# Echoes nothing; sets HELPER_RESULT from a RESULT line.
HELPER_RESULT=""
run_helper_lines() {
    local level msg
    while IFS=$'\t' read -r level msg; do
        case "$level" in
            RESULT) HELPER_RESULT="$msg" ;;
            *)      log_msg "$level" "$msg" ;;
        esac
    done < <(py "$@")
}

# ---------------------------------------------------------------------------
# build
# ---------------------------------------------------------------------------
cmd_build() {
    require_tools
    local output_path="$DEFAULT_BUNDLE" pattern="$DEFAULT_PATTERN" base="" apply_env=0 enterprise=0

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --output)    output_path="${2:-}"; shift 2 ;;
            --pattern)   pattern="${2:-}"; shift 2 ;;
            --base)      base="${2:-}"; shift 2 ;;
            --allowlist) ALLOWLIST_PATH="${2:-}"; shift 2 ;;
            --include-enterprise-cas) enterprise=1; shift ;;
            --apply-env) apply_env=1; shift ;;
            --quiet)     QUIET=1; shift ;;
            -h|--help)
                cat <<EOF
Usage: $PROG build [--output PATH] [--pattern REGEX] [--base PEM] [--allowlist FILE]
                   [--include-enterprise-cas] [--apply-env] [--quiet]

Builds one bundle = base bundle + Zscaler certs from the Keychain + the CA certs from every bundle
the developer already points their tools at (env vars, .npmrc, .curlrc, git/pip config), so using
this bundle never removes trust they had before.

  --base PEM       Default $DEFAULT_BASE (falls back to certifi if missing)
  --allowlist FILE SHA-256 fingerprints of the Zscaler certs to trust (default $ALLOWLIST_PATH).
                   Without the file, any keychain cert whose subject matches --pattern is used.
  --include-enterprise-cas
                   Also merge the CA certs from the System keychain (for corporate-MDM-installed
                   internal CAs). Off by default.
  --apply-env      Then run '$PROG env --write'.
Logs to $DEFAULT_LOG_PATH. Exit codes: 0 ok, 2 no Zscaler cert in Keychain, 3 missing prerequisite, 1 other error.
EOF
                return 0 ;;
            *) echo "Unknown option for build: $1" >&2; return 1 ;;
        esac
    done

    if [[ -z "$base" ]]; then
        if [[ -f "$DEFAULT_BASE" ]]; then
            base="$DEFAULT_BASE"
        else
            base="$(python3 -c 'import certifi; print(certifi.where())' 2>/dev/null || true)"
        fi
    fi
    LOG_PATH="$DEFAULT_LOG_PATH"
    RUN_ID="$(date +%Y%m%d_%H%M%S)"
    mkdir -p "${LOG_PATH:h}"
    rotate_log "$LOG_PATH"

    if [[ -z "$base" || ! -f "$base" ]]; then
        log_msg "ERROR" "build: no base CA bundle found (tried $DEFAULT_BASE and certifi)."
        record_build 1
        return 1
    fi

    mkdir -p "${output_path:h}"
    local tmp_dir out rc=0 line
    tmp_dir="$(mktemp -d)"
    : > "$tmp_dir/user.txt"
    collect_user_bundles "$tmp_dir/user.txt" >/dev/null 2>&1 || true
    out="$(py build "$base" "$output_path" "$pattern" "$tmp_dir/user.txt" "$enterprise" 2>&1)" || rc=$?
    rm -rf "$tmp_dir"
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        if (( rc )); then log_msg "ERROR" "build: $line"; else log_msg "INFO" "build: $line"; fi
    done <<< "$out"
    if (( rc )); then
        log_msg "ERROR" "build failed (exit $rc); existing bundle, if any, left untouched."
        record_build "$rc"
        return $rc
    fi
    record_build 0

    if (( apply_env )); then
        cmd_env --bundle "$output_path" --write
    fi
}

# ---------------------------------------------------------------------------
# export  (Zscaler certs only, for Docker / other hosts)
# ---------------------------------------------------------------------------
cmd_export() {
    require_tools
    local output_path="$DEFAULT_EXPORT" pattern="$DEFAULT_PATTERN"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --output)    output_path="${2:-}"; shift 2 ;;
            --pattern)   pattern="${2:-}"; shift 2 ;;
            --allowlist) ALLOWLIST_PATH="${2:-}"; shift 2 ;;
            -h|--help)
                cat <<EOF
Usage: $PROG export [--output PATH] [--pattern REGEX] [--allowlist FILE]

Writes ONLY the Zscaler certificates (no other trust) to a PEM file, default
$DEFAULT_EXPORT. Use it for containers on this host, for example:

  docker run -v "$DEFAULT_EXPORT":/usr/local/share/ca-certificates/zscaler.crt:ro IMAGE \\
      sh -c 'update-ca-certificates && ...'
  # Dockerfile:  COPY zscaler-ca.pem /usr/local/share/ca-certificates/zscaler.crt
  #              RUN update-ca-certificates
Containers are never modified by this tool.
EOF
                return 0 ;;
            *) echo "Unknown option for export: $1" >&2; return 1 ;;
        esac
    done
    LOG_PATH="$DEFAULT_LOG_PATH"; RUN_ID="$(date +%Y%m%d_%H%M%S)"
    mkdir -p "${LOG_PATH:h}" "${output_path:h}"
    py export "$output_path" "$pattern"
}

# ---------------------------------------------------------------------------
# fingerprints  (create the trust allowlist)
# ---------------------------------------------------------------------------
cmd_fingerprints() {
    require_tools
    local pattern="$DEFAULT_PATTERN" write_file=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --pattern) pattern="${2:-}"; shift 2 ;;
            --write)   write_file=1; shift ;;
            -h|--help)
                cat <<EOF
Usage: $PROG fingerprints [--pattern REGEX] [--write]

Lists the SHA-256 fingerprints of keychain certificates whose subject matches the pattern.
A certificate's fingerprint is a hash of the certificate itself, so the Zscaler root has the
SAME fingerprint on every machine in your organization (it changes only when your Zscaler admin
rotates the CA). Compare the output with the fingerprint shown in the Zscaler admin portal, then
save the ones you trust to the allowlist ($ALLOWLIST_PATH)
- with --write, or by deploying that file to all Macs from Jamf. List several fingerprints
during a CA rotation. With the allowlist present, the fingerprint is the ONLY test: no name
matching, and the login keychain is also consulted.
EOF
                return 0 ;;
            *) echo "Unknown option for fingerprints: $1" >&2; return 1 ;;
        esac
    done
    if (( write_file )); then
        [[ -e "$ALLOWLIST_PATH" ]] && { echo "Refusing to overwrite existing $ALLOWLIST_PATH" >&2; return 1; }
        mkdir -p "${ALLOWLIST_PATH:h}"
        py fingerprints "$pattern" | grep -v 'EXPIRED' > "$ALLOWLIST_PATH"
        echo "Wrote $ALLOWLIST_PATH; review it against the Zscaler admin portal."
        cat "$ALLOWLIST_PATH"
    else
        py fingerprints "$pattern"
    fi
}

# ---------------------------------------------------------------------------
# restore  (undo recorded changes)
# ---------------------------------------------------------------------------
cmd_restore() {
    require_tools
    local mode="" value="" dry=0 force=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --list)    mode=list; shift ;;
            --last)    mode=last; shift ;;
            --run)     mode=run;  value="${2:-}"; shift 2 ;;
            --file)    mode=file; value="${2:-}"; shift 2 ;;
            --dry-run) dry=1; shift ;;
            --force)   force=1; shift ;;
            --quiet)   QUIET=1; shift ;;
            -h|--help|*)
                cat <<EOF
Usage: $PROG restore (--list | --last | --run RUN_ID | --file PATH) [--dry-run] [--force]

Every change this tool makes is recorded in $JOURNAL_PATH
together with a backup of the original file. restore puts the backups back.
  --list      Show runs and files that can still be restored
  --last      Undo the most recent run that changed anything
  --run ID    Undo every change made by one run
  --file PATH Undo the latest change to one file
  --dry-run   Show what would be restored
  --force     Restore even if the file was modified after our change (for example by an update)
Files changed since our change are skipped unless --force is given.
EOF
                [[ "$1" == -h || "$1" == --help ]] && return 0 || return 1 ;;
        esac
    done
    [[ -n "$mode" ]] || { echo "restore needs --list, --last, --run or --file (see --help)" >&2; return 1; }
    LOG_PATH="$DEFAULT_LOG_PATH"; RUN_ID="$(date +%Y%m%d_%H%M%S)"
    mkdir -p "${LOG_PATH:h}"
    HELPER_RESULT=""
    run_helper_lines restore "$mode" "$value" "$dry" "$force"
    [[ "$mode" == list ]] && return 0
    [[ "$HELPER_RESULT" == 0 ]] && return 0
    return ${HELPER_RESULT:-1}
}

# ---------------------------------------------------------------------------
# env
# ---------------------------------------------------------------------------
# Does the developer already configure this tool's trust somewhere else? (then we stay out of it)
env_var_conflict() {
    local v="$1" re
    case "$v" in
        CURL_CA_BUNDLE)
            [[ -f "$HOME/.curlrc" ]] && grep -Eq '^[[:space:]]*(--?)?cacert' "$HOME/.curlrc" && { print "~/.curlrc sets cacert"; return 0; } ;;
        GIT_SSL_CAINFO)
            [[ -n "$(git config --global --get http.sslCAInfo 2>/dev/null)" ]] && { print "git config http.sslCAInfo is set"; return 0; } ;;
        PIP_CERT)
            local f
            for f in "$HOME/.config/pip/pip.conf" "$HOME/.pip/pip.conf" "$HOME/Library/Application Support/pip/pip.conf"; do
                [[ -f "$f" ]] && grep -Eq '^[[:space:]]*cert[[:space:]]*=' "$f" && { print "pip.conf sets cert"; return 0; }
            done ;;
    esac
    return 1
}

cmd_env() {
    local bundle_path="$DEFAULT_BUNDLE" write_file=0 launchctl_set=0 target_rc="$HOME/.zshenv"
    local follow_symlink=0

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --bundle)    bundle_path="${2:-}"; shift 2 ;;
            --write)     write_file=1; shift ;;
            --file)      target_rc="${2:-}"; shift 2 ;;
            --launchctl) launchctl_set=1; shift ;;
            --follow-symlink) follow_symlink=1; shift ;;
            -h|--help)
                cat <<EOF
Usage: $PROG env [--bundle PATH] [--write] [--file PATH] [--launchctl] [--follow-symlink]

Makes the combined bundle the default trust for tools that have no setting of their own, WITHOUT
overriding anything the developer already configured:
  * ~/.zshenv gets a single line that loads $ENV_SH (generated, owned by this tool).
  * Each variable there is only set if it is not already set (: \${VAR:=bundle}), and is left out when
    the tool's own config (~/.curlrc cacert, git http.sslCAInfo, pip.conf cert) already decides.
  * The loader does nothing if the bundle file is missing.
  * ~/.zshenv is not touched if it is a symlink (dotfiles repo) unless --follow-symlink is given.
  --launchctl also runs 'launchctl setenv' for variables not already set, so GUI apps see them.
Without --write the generated content is only printed. Undo with: $PROG restore --last
EOF
                return 0 ;;
            *) echo "Unknown option for env: $1" >&2; return 1 ;;
        esac
    done

    local v why body
    local -a use_vars
    body="# Generated by ZscalerCaSync. Do not edit; re-created by '$PROG env --write'."$'\n'
    body+="# Variables you already set (earlier files, shell profile, tool configs) are never overridden."$'\n'
    body+="[ -r \"$bundle_path\" ] || return 0"$'\n'
    for v in "${ENV_VARS[@]}"; do
        if why="$(env_var_conflict "$v")"; then
            body+="# $v not set: $why"$'\n'
            continue
        fi
        use_vars+=("$v")
        body+=": \${$v:=\"$bundle_path\"}; export $v"$'\n'
    done
    local loader="$ENV_MARK_START"$'\n'
    loader+="[ -r \"$ENV_SH\" ] && . \"$ENV_SH\""$'\n'
    loader+="$ENV_MARK_END"

    if (( write_file )); then
        if [[ -L "$target_rc" ]] && (( ! follow_symlink )); then
            log_msg "WARN" "env: $target_rc is a symlink (managed elsewhere, for example a dotfiles repo); not modified. Add this line yourself, or use --follow-symlink:"
            printf '%s\n' "$loader" >&2
            return 0
        fi
        mkdir -p "${ENV_SH:h}"
        printf '%s' "$body" > "$ENV_SH.tmp.$$" && mv -f "$ENV_SH.tmp.$$" "$ENV_SH"
        printf '%s\n' "$loader" | write_block "$target_rc" "$ENV_MARK_START" "$ENV_MARK_END"
    else
        printf '# --- %s ---\n%s\n# --- %s (loaded by ~/.zshenv) ---\n%s' "$target_rc" "$loader" "$ENV_SH" "$body"
    fi

    if (( launchctl_set )); then
        local n=0
        for v in "${use_vars[@]}"; do
            if [[ -z "$(launchctl getenv "$v" 2>/dev/null)" ]]; then
                launchctl setenv "$v" "$bundle_path" && n=$(( n + 1 ))
            fi
        done
        echo "Set $n variable(s) via launchctl (restart GUI apps to pick them up)."
    fi
}

# ---------------------------------------------------------------------------
# hook
# ---------------------------------------------------------------------------
cmd_hook() {
    local target_rc="$HOME/.zshrc" write_file=0

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --write) write_file=1; shift ;;
            --file)  target_rc="${2:-}"; shift 2 ;;
            -h|--help) echo "Usage: $PROG hook [--write] [--file PATH]"; return 0 ;;
            *) echo "Unknown option for hook: $1" >&2; return 1 ;;
        esac
    done

    local block
    block="$(cat <<'EOF'
# >>> ZscalerCaSync hooks >>>
_zscaler_refresh_bundle() {
    emulate -L zsh
    [[ -x "__SCRIPT__" ]] || return 0
    "__SCRIPT__" build >/dev/null 2>&1 &!
}

_zscaler_should_refresh() {
    emulate -L zsh
    local tool="$1" a="${2:-}" b="${3:-}"
    case "$tool" in
        brew)     [[ "$a" == (install|upgrade|reinstall) ]] ;;
        pip|pip3) [[ "$a" == install ]] ;;
        uv)
            case "$a $b" in
                "pip install"|"pip sync"|"tool install"|"tool upgrade"|"sync "*|"add "*) return 0 ;;
                *) return 1 ;;
            esac ;;
        *) return 1 ;;
    esac
}

_zscaler_wrap() {
    emulate -L zsh
    local tool="$1"; shift
    command "$tool" "$@"
    local rc=$?
    if (( rc == 0 )) && _zscaler_should_refresh "$tool" "$@"; then
        _zscaler_refresh_bundle
    fi
    return $rc
}

brew() { _zscaler_wrap brew "$@" }
pip()  { _zscaler_wrap pip "$@" }
pip3() { _zscaler_wrap pip3 "$@" }
uv()   { _zscaler_wrap uv "$@" }
# <<< ZscalerCaSync hooks <<<
EOF
)"
    block="${block//__SCRIPT__/$SCRIPT_SELF}"

    if (( write_file )); then
        printf '%s\n' "$block" | write_block "$target_rc" "$HOOK_MARK_START" "$HOOK_MARK_END"
    else
        printf '%s\n' "$block"
    fi
}

# ---------------------------------------------------------------------------
# sync
# ---------------------------------------------------------------------------
cmd_sync() {
    require_tools
    local mode="scan" pattern="$DEFAULT_PATTERN" backup_dir="$DEFAULT_BACKUP_DIR"
    local log_path="$DEFAULT_LOG_PATH" keep_days="$DEFAULT_KEEP_DAYS"
    local -a search_roots pos_roots skip_protected
    local scan_protected=0 deep_scan=0
    search_roots=("$HOME" /opt/homebrew /opt /usr/local)
    pos_roots=()

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --mode)       mode="${2:-}"; shift 2 ;;
            --pattern)    pattern="${2:-}"; shift 2 ;;
            --backup-dir) backup_dir="${2:-}"; shift 2 ;;
            --log-path)   log_path="${2:-}"; shift 2 ;;
            --allowlist)  ALLOWLIST_PATH="${2:-}"; shift 2 ;;
            --quiet)      QUIET=1; shift ;;
            --deep-scan)  deep_scan=1; shift ;;
            --allow-project-files) ALLOW_PROJECT=1; shift ;;
            --no-java)    JAVA_ON=0; shift ;;
            --scan-protected-folders) scan_protected=1; shift ;;
            --keep-days)  keep_days="${2:-}"; shift 2 ;;
            -h|--help)
                cat <<EOF
Usage: $PROG sync [--mode Scan|Fix] [--pattern REGEX] [--allowlist FILE] [--backup-dir DIR]
                  [--log-path FILE] [--keep-days N] [--quiet] [--deep-scan]
                  [--allow-project-files] [--no-java] [ROOT_DIR ...]

  Default scope (fast, predictable): variables / ~/.zshenv|.zprofile|.zshrc / .npmrc / .curlrc /
  git and pip config that point to a bundle, Homebrew bundles, certifi inside every Python
  (system, pyenv, conda, project .venv, pipx, uv tools), and Java truststores (cacerts, via keytool).
  --deep-scan     Also search \$HOME, /opt and /usr/local for bundle-like file names. Any ROOT_DIR
                  argument implies a deep scan of just those directories.
  --allow-project-files
                  Also modify bundles that live inside a git work tree or a Docker build context.
                  Default: skip them (they would dirty a repo or bake the corporate CA into an image).
                  Installed copies (site-packages, Homebrew Cellar, ...) are always in scope.
  --no-java       Leave Java truststores alone.
  Only files made up entirely of CA certificates (no leaf certs, no private keys) are modified.
  Every change is backed up and recorded in the journal; undo with '$PROG restore'.
  --keep-days N   In Fix mode, delete backup runs older than N days (default $DEFAULT_KEEP_DAYS);
                  the backup of a file that is still in its changed state is never deleted.
  --quiet         Log to file only, no console output (for background runs)
  Exit codes: 0 ok, 1 error/no Zscaler cert, 3 missing prerequisite, 4 some bundles could not be fixed
  --scan-protected-folders
                  With a deep scan, include ~/Desktop, ~/Documents, ~/Downloads, ~/Movies, ~/Music,
                  ~/Pictures (macOS shows privacy prompts for these unless Full Disk Access is granted).
EOF
                return 0 ;;
            --) shift; pos_roots+=("$@"); break ;;
            -*) echo "Unknown option for sync: $1" >&2; return 1 ;;
            *)  pos_roots+=("$1"); shift ;;
        esac
    done

    mode="${(L)mode}"
    if [[ "$mode" != "scan" && "$mode" != "fix" ]]; then
        echo "Invalid --mode '$mode'. Must be Scan or Fix." >&2
        return 1
    fi
    if [[ ! "$keep_days" =~ '^[0-9]+$' ]]; then
        echo "--keep-days must be a non-negative integer." >&2
        return 1
    fi
    if (( ${#pos_roots} > 0 )); then
        search_roots=("${pos_roots[@]}")
        deep_scan=1
    fi

    skip_protected=()
    if (( ! scan_protected )); then
        local d
        for d in Desktop Documents Downloads Movies Music Pictures; do
            skip_protected+=(-o -path "$HOME/$d")
        done
    fi

    LOG_PATH="$log_path"
    BACKUP_DIR="$backup_dir"
    RUN_ID="$(date +%Y%m%d_%H%M%S)"
    mkdir -p "${log_path:h}"
    rotate_log "$log_path"
    [[ "$mode" == "fix" ]] && mkdir -p "$backup_dir"

    local tmp_dir
    tmp_dir="$(mktemp -d)"

    {
        local cand="$tmp_dir/candidates.txt" env_file="$tmp_dir/env.txt"
        local hb_file="$tmp_dir/hb.txt" certifi_file="$tmp_dir/certifi.txt"
        : > "$cand"; : > "$env_file"; : > "$hb_file"; : > "$certifi_file"

        local rel cell py_bin py_candidate c_path root bp
        local level msg missing_n=0 updated_n=0 fatal=0 error_n=0

        log_msg "INFO" "Starting Zscaler CA bundle sync in [$mode] mode (run $RUN_ID)."

        # 1. Bundles the developer already points tools at
        collect_user_bundles "$env_file"

        # 2. Homebrew
        local -a brew_prefixes
        brew_prefixes=(/opt/homebrew /usr/local)
        if command -v brew >/dev/null 2>&1; then
            local active_prefix
            active_prefix="$(brew --prefix 2>/dev/null || true)"
            if [[ -n "$active_prefix" ]]; then
                brew_prefixes=("$active_prefix" "${brew_prefixes[@]}")
            fi
        fi
        for bp in ${(u)brew_prefixes}; do
            [[ -d "$bp" ]] || continue
            for rel in etc/ca-certificates/cert.pem etc/openssl/cert.pem etc/openssl@3/cert.pem \
                       share/ca-certificates/cacert.pem; do
                [[ -f "$bp/$rel" ]] && printf '%s\n' "$bp/$rel" >> "$hb_file"
            done
            for cell in "$bp"/Cellar/ca-certificates/*/share/ca-certificates/cacert.pem(N); do
                printf '%s\n' "$cell" >> "$hb_file"
            done
        done

        # 3. certifi from every Python we can find
        local -a py_bins
        py_bins=("$(command -v python3)")
        for py_candidate in \
            "$HOME"/*/.venv/bin/python3(N) \
            "$HOME"/*/venv/bin/python3(N) \
            "$HOME"/.*venv*/bin/python3(N) \
            "$HOME"/.pyenv/versions/*/bin/python3(N) \
            "$HOME"/.local/pipx/venvs/*/bin/python3(N) \
            "$HOME"/Library/Application\ Support/pipx/venvs/*/bin/python3(N) \
            "$HOME"/.local/share/uv/tools/*/bin/python3(N) \
            "$HOME"/.local/share/uv/python/*/bin/python3(N) \
            "$HOME"/miniforge3/bin/python3(N) \
            "$HOME"/miniconda3/bin/python3(N) \
            "$HOME"/anaconda3/bin/python3(N) \
            "$HOME"/miniforge3/envs/*/bin/python3(N) \
            "$HOME"/miniconda3/envs/*/bin/python3(N) \
            "$HOME"/anaconda3/envs/*/bin/python3(N)
        do
            [[ -x "$py_candidate" ]] && py_bins+=("$py_candidate")
        done
        for py_bin in ${(u)py_bins}; do
            # The system stub must not be run without Command Line Tools
            if [[ "$py_bin" == /usr/bin/python3 ]] && ! xcode-select -p >/dev/null 2>&1; then continue; fi
            c_path="$("$py_bin" -c 'import certifi; print(certifi.where())' 2>/dev/null || true)"
            [[ -n "$c_path" ]] && printf '%s\n' "$c_path" >> "$certifi_file"
        done

        log_msg "INFO" "Candidates: $(grep -c . "$env_file" || true) configured, $(grep -c . "$hb_file" || true) Homebrew, $(grep -c . "$certifi_file" || true) certifi (before de-duplication)."
        cat "$env_file" "$hb_file" "$certifi_file" >> "$cand"

        # 4. Optional filesystem sweep (stays on one device; skips Library, caches, VCS, backups)
        if (( deep_scan )); then
            log_msg "INFO" "Deep scan of: ${(j:, :)${(u)search_roots}}"
            for root in ${(u)search_roots}; do
                [[ -d "$root" ]] || continue
                find "$root" -xdev \
                    \( -path '*/.git' -o -path '*/__pycache__' -o -path '*/node_modules' \
                       -o -name '*.app' -o -name '*.appex' -o -name '*.framework' -o -name '*.xpc' \
                       -o -path '*/.Trash' -o -path '*/.cache' -o -path '*/.cargo/registry' \
                       -o -path "$HOME/Library" -o -path "$backup_dir" "${skip_protected[@]}" \) -prune -o \
                    -type f \( \
                        -name 'cacert.pem' -o -name 'ca-bundle.crt' -o -name 'ca-bundle.pem' -o \
                        -name 'curl-ca-bundle.crt' -o -name 'ca-certificates.crt' -o -name 'cert.pem' -o \
                        \( \( -path '*/*venv*/*' -o -path '*/env/*' -o -path '*/*conda*/*' -o \
                              -path '*/*pyenv*/*' -o -path '*/*poetry*/*' -o -path '*/*virtualenv*/*' \) \
                           \( -name '*ca*.pem' -o -name '*cert*.pem' -o -name '*bundle*.pem' -o \
                              -name '*ca*.crt' -o -name '*cert*.crt' -o -name '*bundle*.crt' \) \) \
                    \) -print >> "$cand" 2>/dev/null || true
            done
        fi

        # 5. One Python process checks (and optionally fixes) everything
        while IFS=$'\t' read -r level msg; do
            case "$level" in
                SUMMARY) missing_n="${msg%%$'\t'*}"; updated_n="${msg#*$'\t'}" ;;
                FATAL)   log_msg "ERROR" "$msg"; fatal=1 ;;
                ERROR)   error_n=$(( error_n + 1 )); log_msg "ERROR" "$msg" ;;
                *)       log_msg "$level" "$msg" ;;
            esac
        done < <(py sync "$mode" "$pattern" "$backup_dir" "$RUN_ID" < "$cand")

        if (( fatal )); then
            write_status sync_result=NO_ZSCALER_CERT "sync_mode=$mode" "sync_time=$(now_iso)" \
                         "sync_epoch=$(date +%s)" "sync_run=$RUN_ID"
            return 1
        fi

        local sync_res=OK unresolved=$(( missing_n - updated_n ))
        if (( error_n > 0 )); then
            sync_res="ERRORS:$error_n"
        elif (( unresolved > 0 )); then
            sync_res="MISSING:$unresolved"
        fi
        write_status "sync_result=$sync_res" "sync_mode=$mode" "sync_missing=$missing_n" \
                     "sync_updated=$updated_n" "sync_errors=$error_n" "sync_time=$(now_iso)" \
                     "sync_epoch=$(date +%s)" "sync_run=$RUN_ID"

        if [[ "$mode" == "fix" && -d "$backup_dir" ]]; then
            run_helper_lines prune "$backup_dir" "$keep_days"
        fi

        log_msg "INFO" "Summary -> Mode: $mode | Bundles with missing certs: $missing_n | Bundles updated: $updated_n | Log: $log_path"
        if (( error_n > 0 )); then
            return 4
        fi
    } always {
        rm -rf "$tmp_dir"
    }
}

# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------
subcmd="${1:-}"
case "$subcmd" in
    build) shift; cmd_build "$@" ;;
    sync)  shift; cmd_sync "$@" ;;
    restore)      shift; cmd_restore "$@" ;;
    export)       shift; cmd_export "$@" ;;
    fingerprints) shift; cmd_fingerprints "$@" ;;
    env)   shift; cmd_env "$@" ;;
    hook)  shift; cmd_hook "$@" ;;
    -h|--help|"") print_main_help ;;
    *) echo "Unknown command: $subcmd" >&2; print_main_help; exit 1 ;;
esac
