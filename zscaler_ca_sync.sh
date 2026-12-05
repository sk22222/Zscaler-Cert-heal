#!/usr/bin/env zsh
#
# Scans macOS CA bundles (including virtual environments, Homebrew, pip/certifi,
# Node.js, and CA environment variables) for missing Zscaler certificates from
# macOS Keychains and optionally appends them with backup and logging.

set -euo pipefail

MODE="Scan"
SEARCH_ROOTS=("$HOME" "/opt/homebrew" "/opt" "/usr/local")
CUSTOM_ROOTS=0
ZSCALER_PATTERN="Zscaler"
BACKUP_DIR="$HOME/Library/Application Support/ZscalerCaSync/Backups"
LOG_PATH="$HOME/Library/Logs/ZscalerCaSync/zscaler_ca_sync.log"

usage() {
    cat <<EOF
Usage: $(basename "$0") [--mode Scan|Fix] [--pattern REGEX] [--backup-dir DIR] [--log-path FILE] [ROOT_DIR ...]

Options:
  --mode MODE         Scan (default) or Fix.
  --pattern REGEX     Regex to match Zscaler subject/issuer in Keychains (default: Zscaler).
  --backup-dir DIR    Directory for bundle backups before modification.
  --log-path FILE     Log file path.
  -h, --help          Show this help message.

Positional arguments override default search roots if provided.
EOF
}

POSITIONAL_ROOTS=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode)
            MODE="${2:-}"
            shift 2
            ;;
        --pattern)
            ZSCALER_PATTERN="${2:-}"
            shift 2
            ;;
        --backup-dir)
            BACKUP_DIR="${2:-}"
            shift 2
            ;;
        --log-path)
            LOG_PATH="${2:-}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            POSITIONAL_ROOTS+=("$@")
            break
            ;;
        -*)
            echo "Unknown option: $1" >&2
            usage
            exit 1
            ;;
        *)
            POSITIONAL_ROOTS+=("$1")
            shift
            ;;
    esac
done

if [[ "$MODE" != "Scan" && "$MODE" != "Fix" ]]; then
    echo "Invalid --mode '$MODE'. Must be Scan or Fix." >&2
    exit 1
fi

if [[ ${#POSITIONAL_ROOTS[@]} -gt 0 ]]; then
    SEARCH_ROOTS=("${POSITIONAL_ROOTS[@]}")
    CUSTOM_ROOTS=1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "python3 is required to parse PEM/DER certificates." >&2
    exit 1
fi

mkdir -p "$(dirname "$LOG_PATH")"
if [[ "$MODE" == "Fix" ]]; then
    mkdir -p "$BACKUP_DIR"
fi

RUN_ID="$(date +%Y%m%d_%H%M%S)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

log_msg() {
    local level="$1"
    local message="$2"
    local ts line
    ts="$(date '+%Y-%m-%d %H:%M:%S')"
    line="[$ts] [$RUN_ID] [$level]$message"
    printf '%s\n' "$line" >> "$LOG_PATH"

    case "$level" in
        WARN)   printf '\033[33m%s\033[0m\n' "$line" >&2 ;;
        ERROR)  printf '\033[31m%s\033[0m\n' "$line" >&2 ;;
        CHANGE) printf '\033[32m%s\033[0m\n' "$line" ;;
        *)      printf '%s\n' "$line" ;;
    esac
}

canonical_file() {
    local p="$1"
    [[ -f "$p" ]] || return 1
    local resolved
    resolved="$(cd "$(dirname "$p")" && pwd)/$(basename "$p")"
    if [[ -L "$resolved" ]]; then
        python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$resolved"
    else
        printf '%s\n' "$resolved"
    fi
}

# Extract matching Zscaler certs from macOS keychains into TSV:
# <SHA256_HEX>\t<SUBJECT>\t<PEM_FILE_PATH>
ZSCALER_INDEX="$TMP_DIR/zscaler_certs.tsv"
ZSCALER_PEM_DIR="$TMP_DIR/zscaler_pems"
mkdir -p "$ZSCALER_PEM_DIR"

python3 - "$ZSCALER_PATTERN" "$ZSCALER_PEM_DIR" "$ZSCALER_INDEX" <<'PY'
import base64
import hashlib
import os
import re
import subprocess
import sys

pattern = re.compile(sys.argv[1], re.IGNORECASE)
pem_dir = sys.argv[2]
index_path = sys.argv[3]

keychains = [
    "/System/Library/Keychains/SystemRootCertificates.keychain",
    "/Library/Keychains/System.keychain",
]
login_kc = os.path.expanduser("~/Library/Keychains/login.keychain-db")
if os.path.exists(login_kc):
    keychains.append(login_kc)

raw_pem_chunks = []
for kc in keychains:
    if not os.path.exists(kc):
        continue
    res = subprocess.run(
        ["security", "find-certificate", "-a", "-p", kc],
        capture_output=True,
        text=True,
    )
    if res.returncode == 0 and res.stdout:
        raw_pem_chunks.append(res.stdout)

combined = "\n".join(raw_pem_chunks)
blocks = re.findall(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    combined,
    flags=re.DOTALL,
)

seen = {}
for block in blocks:
    b64 = "".join(
        line.strip()
        for line in block.splitlines()
        if not line.startswith("-----")
    )
    if not b64:
        continue
    try:
        der = base64.b64decode(b64, validate=False)
    except Exception:
        continue

    fp = hashlib.sha256(der).hexdigest().upper()
    if fp in seen:
        continue

    subject = ""
    try:
        proc = subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-noout", "-subject"],
            input=der,
            capture_output=True,
        )
        if proc.returncode == 0:
            subject = proc.stdout.decode("utf-8", errors="replace").strip()
    except Exception:
        pass

    if not subject:
        subject = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in der.decode("latin1"))

    if pattern.search(subject):
        clean_subj = subject.replace("\t", " ").replace("\n", " ").strip()
        wrapped_b64 = "\n".join(b64[i:i+64] for i in range(0, len(b64), 64))
        norm_pem = f"-----BEGIN CERTIFICATE-----\n{wrapped_b64}\n-----END CERTIFICATE-----\n"
        pem_path = os.path.join(pem_dir, f"{fp}.pem")
        with open(pem_path, "w", encoding="utf-8") as f:
            f.write(norm_pem)
        seen[fp] = (clean_subj, pem_path)

with open(index_path, "w", encoding="utf-8") as out:
    for fp, (subj, pem_path) in seen.items():
        out.write(f"{fp}\t{subj}\t{pem_path}\n")
PY

ZSCALER_FPS=()
ZSCALER_SUBJS=()
ZSCALER_FILES=()

while IFS=$'\t' read -r fp subj pem_file; do
    [[ -z "$fp" ]] && continue
    ZSCALER_FPS+=("$fp")
    ZSCALER_SUBJS+=("$subj")
    ZSCALER_FILES+=("$pem_file")
done < "$ZSCALER_INDEX"

log_msg "INFO" "Starting Zscaler CA bundle sync in [$MODE] mode."

if [[ ${#ZSCALER_FPS[@]} -eq 0 ]]; then
    log_msg "ERROR" "No certificates matching '$ZSCALER_PATTERN' found in macOS Keychains."
    exit 1
fi

log_msg "INFO" "Found ${#ZSCALER_FPS[@]} Zscaler certificate(s) in macOS Keychains:"
for idx in {1..${#ZSCALER_FPS[@]}}; do
    log_msg "INFO" "  - [${ZSCALER_FPS[$idx]}] ${ZSCALER_SUBJS[$idx]}"
done

# Collect CA environment variables and config files (including pip and Node.js)
ENV_BUNDLES_FILE="$TMP_DIR/env_bundles.txt"
: > "$ENV_BUNDLES_FILE"

record_bundle_path() {
    local source_tag="$1"
    local var_name="$2"
    local raw_val="$3"

    [[ -n "$raw_val" ]] || return 0
    local expanded="${~raw_val}"
    expanded="${expanded%\"}"
    expanded="${expanded#\"}"
    expanded="${expanded%\'}"
    expanded="${expanded#\'}"
    expanded="${expanded/\$HOME/$HOME}"

    log_msg "INFO" "[$source_tag] $var_name = '$expanded'"
    if [[ -f "$expanded" ]]; then
        local canon
        canon="$(canonical_file "$expanded" || true)"
        if [[ -n "$canon" ]]; then
            printf '%s\n' "$canon" >> "$ENV_BUNDLES_FILE"
        fi
    else
        log_msg "WARN" "[$source_tag] $var_name points to a missing or non-file path: '$expanded'"
    fi
}

CA_ENV_VARS=(
    "REQUESTS_CA_BUNDLE"
    "SSL_CERT_FILE"
    "CURL_CA_BUNDLE"
    "PIP_CERT"
    "CERT_PATH"
    "NODE_EXTRA_CA_CERTS"
    "npm_config_cafile"
)
ZSH_PROFILES=("$HOME/.zshenv" "$HOME/.zprofile" "$HOME/.zshrc")

for var_name in "${CA_ENV_VARS[@]}"; do
    cur_val="${(P)var_name:-}"
    if [[ -n "$cur_val" ]]; then
        record_bundle_path "ENV process" "$var_name" "$cur_val"
    fi

    for rc_file in "${ZSH_PROFILES[@]}"; do
        [[ -f "$rc_file" ]] || continue
        while IFS= read -r line; do
            if [[ "$line" =~ "^[[:space:]]*(export[[:space:]]+)?${var_name}=(.+)$" ]]; then
                record_bundle_path "ENV ${rc_file:t}" "$var_name" "${match[2]}"
            fi
        done < "$rc_file"
    done
done

# Check ~/.npmrc for cafile= setting
NPMRC_FILE="$HOME/.npmrc"
if [[ -f "$NPMRC_FILE" ]]; then
    while IFS= read -r line; do
        if [[ "$line" =~ "^[[:space:]]*cafile[[:space:]]*=[[:space:]]*(.+)$" ]]; then
            record_bundle_path "NPMRC" "cafile" "${match[1]}"
        fi
    done < "$NPMRC_FILE"
fi

# Query Homebrew prefixes and known formula CA bundles
HOMEBREW_BUNDLES_FILE="$TMP_DIR/homebrew_bundles.txt"
: > "$HOMEBREW_BUNDLES_FILE"

BREW_PREFIXES=("/opt/homebrew" "/usr/local")
if command -v brew >/dev/null 2>&1; then
    active_prefix="$(brew --prefix 2>/dev/null || true)"
    if [[ -n "$active_prefix" ]]; then
        BREW_PREFIXES=("$active_prefix" "${BREW_PREFIXES[@]}")
    fi
fi

for bp in ${(u)BREW_PREFIXES}; do
    [[ -d "$bp" ]] || continue
    for rel in \
        "etc/ca-certificates/cert.pem" \
        "etc/openssl/cert.pem" \
        "etc/openssl@3/cert.pem" \
        "share/ca-certificates/cacert.pem"
    do
        canon="$(canonical_file "$bp/$rel" || true)"
        if [[ -n "$canon" ]]; then
            printf '%s\n' "$canon" >> "$HOMEBREW_BUNDLES_FILE"
        fi
    done

    for cell_cert in "$bp"/Cellar/ca-certificates/*/*/share/ca-certificates/cacert.pem(N) \
                     "$bp"/Cellar/openssl*/*/*/cert.pem(N); do
        canon
