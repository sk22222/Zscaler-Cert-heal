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
import base64, hashlib, os, re, shutil, subprocess, sys, tempfile

PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)
KEYCHAINS = [
    "/System/Library/Keychains/SystemRootCertificates.keychain",
    "/Library/Keychains/System.keychain",
    os.path.expanduser("~/Library/Keychains/login.keychain-db"),
]
MAX_BUNDLE_BYTES = 5_000_000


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


# Signed / SIP-protected locations: modifying files here breaks code signatures or is blocked.
PROTECTED_SUFFIXES = (".app", ".appex", ".framework", ".xpc", ".plugin", ".prefpane", ".kext", ".saver")
PROTECTED_PREFIXES = ("/System/", "/Applications/", "/usr/lib/", "/usr/bin/", "/bin/", "/sbin/")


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


_ca_cache = {}
LARGE_BUNDLE = 50  # bundles this big are assumed to be trust stores; skip per-cert CA checks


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


def keychain_certs():
    chunks = []
    for kc in KEYCHAINS:
        if not os.path.exists(kc):
            continue
        r = subprocess.run(["security", "find-certificate", "-a", "-p", kc],
                           capture_output=True, text=True)
        if r.returncode == 0 and r.stdout:
            chunks.append(r.stdout)
    return parse_pem("\n".join(chunks))


def zscaler_certs(pattern_src):
    """Return ({fp: (subject, pem)}, expired_skipped). Pre-filters literal patterns
    on the raw DER bytes so openssl only runs for plausible matches."""
    pat = re.compile(pattern_src, re.I)
    literal = pattern_src.lower().encode() if re.fullmatch(r"[\w .-]+", pattern_src) else None
    found, expired_skipped, seen = {}, 0, set()
    for fp, der, b64 in keychain_certs():
        if fp in seen:
            continue
        seen.add(fp)
        if literal and literal not in der.lower():
            continue
        subj, expired = cert_info(der)
        if subj is None:
            subj = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in der.decode("latin1"))
        if not pat.search(subj):
            continue
        if expired:
            expired_skipped += 1
            continue
        found[fp] = (" ".join(subj.split()), wrap_pem(b64))
    return found, expired_skipped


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


def cmd_build(base, out, pattern):
    found, expired = zscaler_certs(pattern)
    if expired:
        print(f"Note: ignored {expired} expired certificate(s).", file=sys.stderr)
    if not found:
        print(f"Error: no valid certificates matching '{pattern}' in macOS Keychains; "
              f"bundle NOT written.", file=sys.stderr)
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
    atomic_write(out, "\n".join(merged) + "\n")
    print(f"Wrote {len(merged)} cert(s) to {out} "
          f"({added} added from Keychain, {len(found)} Zscaler cert(s) in bundle; base: {base})")
    return 0


def cmd_sync(mode, pattern, backup_dir, run_id):
    def emit(level, msg):
        print(f"{level}\t{msg}", flush=True)

    found, expired = zscaler_certs(pattern)
    if expired:
        emit("WARN", f"Ignored {expired} expired certificate(s) matching '{pattern}'.")
    if not found:
        emit("FATAL", f"No valid certificates matching '{pattern}' found in macOS Keychains.")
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
            run_dir = os.path.join(backup_dir, run_id)
            os.makedirs(run_dir, exist_ok=True)
            backup = os.path.join(run_dir, bp.replace("/", "_"))
            shutil.copy2(bp, backup)
            adds = "".join(f"# Added by ZscalerCaSync ({run_id}): {s} [{fp}]\n{pem}\n"
                           for fp, s, pem in missing)
            atomic_write(bp, content + ("" if content.endswith("\n") else "\n") + adds)
            updated_n += 1
            emit("CHANGE", f"[FIXED] Backed up to '{backup}' and appended {len(missing)} cert(s) to '{bp}'")
        except Exception as e:
            emit("ERROR", f"Could not fix '{bp}': {e}")

    emit("SUMMARY", f"{missing_n}\t{updated_n}")
    return 0


def cmd_block(path, start, end):
    """Insert/replace a marked block (read from stdin) in a file, atomically."""
    block = sys.stdin.read().rstrip("\n")
    exists = os.path.exists(path)
    text = open(path, "r", encoding="utf-8").read() if exists else ""
    if exists:
        shutil.copy2(path, path + ".zscalersync.bak")
    pat = re.compile(re.escape(start) + r".*?" + re.escape(end) + r"\n?", re.S)
    if pat.search(text):
        new, action = pat.sub(lambda m: block + "\n", text, count=1), "Updated"
    else:
        sep = ("" if not text else ("\n" if text.endswith("\n") else "\n\n"))
        new, action = text + sep + block + "\n", "Appended"
    os.makedirs(os.path.dirname(os.path.realpath(path)), exist_ok=True)
    atomic_write(path, new)
    print(action)
    return 0


def main():
    a = sys.argv[1:]
    if a and a[0] == "build":
        return cmd_build(*a[1:4])
    if a and a[0] == "sync":
        return cmd_sync(a[1], a[2], a[3], a[4])
    if a and a[0] == "block":
        return cmd_block(*a[1:4])
    print("unknown helper command", file=sys.stderr)
    return 64


sys.exit(main() or 0)
PY

py() { python3 -c "$PYLIB" "$@"; }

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
    echo "$action block in $file (previous version saved as $file.zscalersync.bak if it existed)"
}

# Normalize a raw value from an rc file / npmrc and record it if it is a file.
record_bundle_path() {
    local out_file="$1" src_tag="$2" var_name="$3" v="$4"
    v="$(print -r -- "$v" | sed -E 's/[[:space:]]+#.*$//; s/^[[:space:]]+//; s/[[:space:]]+$//')"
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
# build
# ---------------------------------------------------------------------------
cmd_build() {
    require_tools
    local output_path="$DEFAULT_BUNDLE" pattern="$DEFAULT_PATTERN" base="" apply_env=0

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --output)    output_path="${2:-}"; shift 2 ;;
            --pattern)   pattern="${2:-}"; shift 2 ;;
            --base)      base="${2:-}"; shift 2 ;;
            --apply-env) apply_env=1; shift ;;
            --quiet)     QUIET=1; shift ;;
            -h|--help)
                echo "Usage: $PROG build [--output PATH] [--pattern REGEX] [--base PEM] [--apply-env] [--quiet]"
                echo "Default base: $DEFAULT_BASE (falls back to certifi if missing)."
                echo "Always logs to $DEFAULT_LOG_PATH. Exit codes: 0 ok, 2 no Zscaler cert in Keychain, 3 missing prerequisite, 1 other error."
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
    local out rc=0 line
    out="$(py build "$base" "$output_path" "$pattern" 2>&1)" || rc=$?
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
# env
# ---------------------------------------------------------------------------
cmd_env() {
    local bundle_path="$DEFAULT_BUNDLE" write_file=0 launchctl_set=0 target_rc="$HOME/.zshenv"

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --bundle)    bundle_path="${2:-}"; shift 2 ;;
            --write)     write_file=1; shift ;;
            --file)      target_rc="${2:-}"; shift 2 ;;
            --launchctl) launchctl_set=1; shift ;;
            -h|--help)
                echo "Usage: $PROG env [--bundle PATH] [--write] [--file PATH] [--launchctl]"
                echo "  --launchctl also runs 'launchctl setenv' so GUI apps (Dock-launched) see the vars."
                return 0 ;;
            *) echo "Unknown option for env: $1" >&2; return 1 ;;
        esac
    done

    local block="$ENV_MARK_START" v
    for v in "${ENV_VARS[@]}"; do
        block+=$'\n'"export $v=\"$bundle_path\""
    done
    block+=$'\n'"$ENV_MARK_END"

    if (( write_file )); then
        printf '%s\n' "$block" | write_block "$target_rc" "$ENV_MARK_START" "$ENV_MARK_END"
    else
        printf '%s\n' "$block"
    fi

    if (( launchctl_set )); then
        for v in "${ENV_VARS[@]}"; do
            launchctl setenv "$v" "$bundle_path"
        done
        echo "Set ${#ENV_VARS[@]} variable(s) via launchctl (restart GUI apps to pick them up)."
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
    local scan_protected=0
    search_roots=("$HOME" /opt/homebrew /opt /usr/local)
    pos_roots=()

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --mode)       mode="${2:-}"; shift 2 ;;
            --pattern)    pattern="${2:-}"; shift 2 ;;
            --backup-dir) backup_dir="${2:-}"; shift 2 ;;
            --log-path)   log_path="${2:-}"; shift 2 ;;
            --quiet)      QUIET=1; shift ;;
            --scan-protected-folders) scan_protected=1; shift ;;
            --keep-days)  keep_days="${2:-}"; shift 2 ;;
            -h|--help)
                cat <<EOF
Usage: $PROG sync [--mode Scan|Fix] [--pattern REGEX] [--backup-dir DIR] [--log-path FILE]
                  [--keep-days N] [--quiet] [ROOT_DIR ...]

  Only files made up entirely of CA certificates (no leaf certs, no private keys) are modified.
  --keep-days N   In Fix mode, delete backup runs older than N days (default $DEFAULT_KEEP_DAYS)
  --quiet         Log to file only, no console output (for background runs)
  Exit codes: 0 ok, 1 error/no Zscaler cert, 3 missing prerequisite, 4 some bundles could not be fixed
  --scan-protected-folders
                  Also scan ~/Desktop, ~/Documents, ~/Downloads, ~/Movies, ~/Music, ~/Pictures.
                  Off by default: macOS shows privacy (TCC) prompts for these unless the
                  caller has Full Disk Access.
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
    fi

    skip_protected=()
    if (( ! scan_protected )); then
        local d
        for d in Desktop Documents Downloads Movies Music Pictures; do
            skip_protected+=(-o -path "$HOME/$d")
        done
    fi

    LOG_PATH="$log_path"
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

        local var_name rc_file line re cur_val bp rel cell py_bin py_candidate c_path root
        local level msg missing_n=0 updated_n=0 fatal=0 error_n=0

        log_msg "INFO" "Starting Zscaler CA bundle sync in [$mode] mode."

        # 1. Environment variables (process + shell profiles) and .npmrc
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
            c_path="$("$py_bin" -c 'import certifi; print(certifi.where())' 2>/dev/null || true)"
            [[ -n "$c_path" ]] && printf '%s\n' "$c_path" >> "$certifi_file"
        done

        log_msg "INFO" "Candidates: $(grep -c . "$env_file" || true) env/npmrc, $(grep -c . "$hb_file" || true) Homebrew, $(grep -c . "$certifi_file" || true) certifi (before de-duplication)."
        cat "$env_file" "$hb_file" "$certifi_file" >> "$cand"

        # 4. Filesystem sweep (stays on one device; skips Library, caches, VCS, backups)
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
            find "$backup_dir" -mindepth 1 -maxdepth 1 -type d -mtime "+$keep_days" \
                -exec rm -rf {} + 2>/dev/null || true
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
    env)   shift; cmd_env "$@" ;;
    hook)  shift; cmd_hook "$@" ;;
    -h|--help|"") print_main_help ;;
    *) echo "Unknown command: $subcmd" >&2; print_main_help; exit 1 ;;
esac
