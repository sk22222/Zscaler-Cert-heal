#!/usr/bin/env zsh
#
# Unified macOS Zscaler CA bundle manager:
#   build : Build/refresh combined PEM bundle (certifi/system + Keychain Zscaler certs)
#   sync  : Scan or Fix individual CA bundles (venvs, Homebrew, certifi, env vars)
#   env   : Print or configure ~/.zshenv environment variables
#   hook  : Print or configure ~/.zshrc wrappers for brew, pip, pip3, and uv

set -euo pipefail

SCRIPT_SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
DEFAULT_BUNDLE="$HOME/Library/Application Support/ZscalerCaSync/zscaler-combined-ca.pem"
DEFAULT_BACKUP_DIR="$HOME/Library/Application Support/ZscalerCaSync/Backups"
DEFAULT_LOG_PATH="$HOME/Library/Logs/ZscalerCaSync/zscaler_ca_sync.log"
DEFAULT_PATTERN="Zscaler"

print_main_help() {
    cat <<EOF
Usage: $(basename "$0") <command> [options]

Commands:
  build   Build or refresh the combined PEM bundle from certifi/system + Keychains
  sync    Scan or Fix individual CA bundles across paths, venvs, Homebrew, and env vars
  env     Show or write CA environment variable exports for ~/.zshenv
  hook    Show or write zsh wrapper functions for brew, pip, pip3, and uv

Run '$(basename "$0") <command> --help' for command-specific options.
EOF
}

require_python3() {
    if ! command -v python3 >/dev/null 2>&1; then
        echo "Error: python3 is required." >&2
        exit 1
    fi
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

extract_keychain_zscaler_tsv() {
    local pattern="$1"
    local pem_dir="$2"
    local index_path="$3"

    python3 - "$pattern" "$pem_dir" "$index_path" <<'PY'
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

raw_chunks = []
for kc in keychains:
    if not os.path.exists(kc):
        continue
    res = subprocess.run(
        ["security", "find-certificate", "-a", "-p", kc],
        capture_output=True,
        text=True,
    )
    if res.returncode == 0 and res.stdout:
        raw_chunks.append(res.stdout)

combined = "\n".join(raw_chunks)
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
}

cmd_build() {
    require_python3
    local output_path="$DEFAULT_BUNDLE"
    local pattern="$DEFAULT_PATTERN"
    local apply_env=0

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --output) output_path="${2:-}"; shift 2 ;;
            --pattern) pattern="${2:-}"; shift 2 ;;
            --apply-env) apply_env=1; shift ;;
            -h|--help)
                cat <<EOF
Usage: $(basename "$0") build [--output PATH] [--pattern REGEX] [--apply-env]
EOF
                return 0
                ;;
            *) echo "Unknown option for build: $1" >&2; return 1 ;;
        esac
    done

    mkdir -p "$(dirname "$output_path")"
    local tmp_dir
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "$tmp_dir"' RETURN

    local base_ca
    base_ca="$(python3 - <<'PY' 2>/dev/null || true
try:
    import certifi
    print(certifi.where())
except Exception:
    pass
PY
)"
    if [[ -z "$base_ca" || ! -f "$base_ca" ]]; then
        if [[ -f "/etc/ssl/cert.pem" ]]; then
            base_ca="/etc/ssl/cert.pem"
        else
            echo "Error: Could not find certifi bundle or /etc/ssl/cert.pem." >&2
            return 1
        fi
    fi

    local kc_raw="$tmp_dir/keychain_all.pem"
    : > "$kc_raw"
    for kc in \
        "/System/Library/Keychains/SystemRootCertificates.keychain" \
        "/Library/Keychains/System.keychain" \
        "$HOME/Library/Keychains/login.keychain-db"
    do
        [[ -f "$kc" ]] && security find-certificate -a -p "$kc" >> "$kc_raw" 2>/dev/null || true
    done

    python3 - "$base_ca" "$kc_raw" "$output_path" "$pattern" <<'PY'
import base64
import hashlib
import re
import subprocess
import sys

base_ca_path, kc_pem_path, out_path, pattern_str = sys.argv[1:5]
pattern = re.compile(pattern_str, re.IGNORECASE)
pem_re = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    flags=re.DOTALL,
)

def parse_certs(text):
    items = []
    for block in pem_re.findall(text):
        b64 = "".join(line.strip() for line in block.splitlines() if not line.startswith("-----"))
        if not b64:
            continue
        try:
            der = base64.b64decode(b64, validate=False)
        except Exception:
            continue
        fp = hashlib.sha256(der).hexdigest().upper()
        wrapped = "\n".join(b64[i:i+64] for i in range(0, len(b64), 64))
        norm = f"-----BEGIN CERTIFICATE-----\n{wrapped}\n-----END CERTIFICATE-----"
        items.append((fp, der, norm))
    return items

def get_subject(der):
    try:
        proc = subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-noout", "-subject"],
            input=der,
            capture_output=True,
        )
        if proc.returncode == 0:
            return proc.stdout.decode("utf-8", errors="replace").strip()
    except Exception:
        pass
    return "".join(ch if 32 <= ord(ch) < 127 else " " for ch in der.decode("latin1"))

with open(base_ca_path, "r", encoding="utf-8", errors="replace") as f:
    base_certs = parse_certs(f.read())

with open(kc_pem_path, "r", encoding="utf-8", errors="replace") as f:
    kc_certs = parse_certs(f.read())

seen = set()
merged = []
added = 0

for fp, _, norm in base_certs:
    if fp not in seen:
        seen.add(fp)
        merged.append(norm)

for fp, der, norm in kc_certs:
    if fp in seen:
        continue
    subj = get_subject(der)
    if pattern.search(subj):
        seen.add(fp)
        clean = subj.replace("\n", " ").strip()
        merged.append(f"# Zscaler cert from macOS Keychain: {clean} [{fp}]\n{norm}")
        added += 1
        print(f"Added Zscaler cert: {clean} [{fp}]")

if added == 0:
    print(f"Warning: No certificates matching '{pattern_str}' found in macOS Keychains.", file=sys.stderr)

with open(out_path, "w", encoding="utf-8") as out:
    out.write("\n".join(merged) + ("\n" if merged else ""))

print(f"Wrote {len(merged)} total certificate(s) ({added} Zscaler) to {out_path}")
PY

    if [[ "$apply_env" -eq 1 ]]; then
        cmd_env --bundle "$output_path" --write
    fi
}

cmd_env() {
    local bundle_path="$DEFAULT_BUNDLE"
    local write_file=0
    local target_rc="$HOME/.zshenv"

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --bundle) bundle_path="${2:-}"; shift 2 ;;
            --write) write_file=1; shift ;;
            --file) target_rc="${2:-}"; shift 2 ;;
            -h|--help)
                cat <<EOF
Usage: $(basename "$0") env [--bundle PATH] [--write] [--file PATH]
EOF
                return 0
                ;;
            *) echo "Unknown option for env: $1" >&2; return 1 ;;
        esac
    done

    local block
    block=$(cat <<EOF
# >>> ZscalerCaSync env >>>
export SSL_CERT_FILE="$bundle_path"
export REQUESTS_CA_BUNDLE="$bundle_path"
export CURL_CA_BUNDLE="$bundle_path"
export PIP_CERT="$bundle_path"
# <<< ZscalerCaSync env <<<
EOF
)

    if [[ "$write_file" -eq 1 ]]; then
        mkdir -p "$(dirname "$target_rc")"
        if [[ -f "$target_rc" ]] && grep -q "# >>> ZscalerCaSync env >>>" "$target_rc"; then
            python3 - "$target_rc" "$block" <<'PY'
import re, sys
path, new_block = sys.argv[1], sys.argv[2]
with open(path, "r", encoding="utf-8") as f:
    text = f.read()
updated = re.sub(
    r"# >>> ZscalerCaSync env >>>.*?# <<< ZscalerCaSync env <<<\n?",
    new_block + "\n",
    text,
    flags=re.DOTALL,
)
with open(path, "w", encoding="utf-8") as f:
    f.write(updated)
PY
            echo "Updated Zscaler CA env block in $target_rc"
        else
            {
                [[ -f "$target_rc" && -s "$target_rc" ]] && printf '\n'
                printf '%s\n' "$block"
            } >> "$target_rc"
            echo "Appended Zscaler CA env block to $target_rc"
        fi
    else
        printf '%s\n' "$block"
    fi
}

cmd_hook() {
    local target_rc="$HOME/.zshrc"
    local write_file=0

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --write) write_file=1; shift ;;
            --file) target_rc="${2:-}"; shift 2 ;;
            -h|--help)
                cat <<EOF
Usage: $(basename "$0") hook [--write] [--file PATH]
EOF
                return 0
                ;;
            *) echo "Unknown option for hook: $1" >&2; return 1 ;;
        esac
    done

    local block
    block=$(cat <<EOF
# >>> ZscalerCaSync hooks >>>
_zscaler_refresh_bundle() {
    if [[ -x "$SCRIPT_SELF" ]]; then
        "$SCRIPT_SELF" build >/dev/null
    fi
}

brew() {
    command brew "\$@"
    local rc=\$?
    if [[ \$rc -eq 0 ]]; then
        case "\${1:-}" in
            upgrade|reinstall|install) _zscaler_refresh_bundle ;;
        esac
    fi
    return \$rc
}

pip() {
    command pip "\$@"
    local rc=\$?
    if [[ \$rc -eq 0 ]]; then
        case "\${1:-}" in
            install|upgrade) _zscaler_refresh_bundle ;;
        esac
    fi
    return \$rc
}

pip3() {
    command pip3 "\$@"
    local rc=\$?
    if [[ \$rc -eq 0 ]]; then
        case "\${1:-}" in
            install|upgrade) _zscaler_refresh_bundle ;;
        esac
    fi
    return \$rc
}

uv() {
    command uv "\$@"
    local rc=\$?
    if [[ \$rc -eq 0 ]]; then
        case "\${1:-}" in
            pip|sync|add|tool) _zscaler_refresh_bundle ;;
        esac
    fi
    return \$rc
}
# <<< ZscalerCaSync hooks <<<
EOF
)

    if [[ "$write_file" -eq 1 ]]; then
        mkdir -p "$(dirname "$target_rc")"
        if [[ -f "$target_rc" ]] && grep -q "# >>> ZscalerCaSync hooks >>>" "$target_rc"; then
            python3 - "$target_rc" "$block" <<'PY'
import re, sys
path, new_block = sys.argv[1], sys.argv[2]
with open(path, "r", encoding="utf-8") as f:
    text = f.read()
updated = re.sub(
    r"# >>> ZscalerCaSync hooks >>>.*?# <<< ZscalerCaSync hooks <<<\n?",
    new_block + "\n",
    text,
    flags=re.DOTALL,
)
with open(path, "w", encoding="utf-8") as f:
    f.write(updated)
PY
            echo "Updated Zscaler CA hooks in $target_rc"
        else
            {
                [[ -f "$target_rc" && -s "$target_rc" ]] && printf '\n'
                printf '%s\n' "$block"
            } >> "$target_rc"
            echo "Appended Zscaler CA hooks to $target_rc"
        fi
    else
        printf '%s\n' "$block"
    fi
}

cmd_sync() {
    require_python3
    local mode="Scan"
    local pattern="$DEFAULT_PATTERN"
    local backup_dir="$DEFAULT_BACKUP_DIR"
    local log_path="$DEFAULT_LOG_PATH"
    local search_roots=("$HOME" "/opt/homebrew" "/opt" "/usr/local")
    local pos_roots=()

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --mode) mode="${2:-}"; shift 2 ;;
            --pattern) pattern="${2:-}"; shift 2 ;;
            --backup-dir) backup_dir="${2:-}"; shift 2 ;;
            --log-path) log_path="${2:-}"; shift 2 ;;
            -h|--help)
                cat <<EOF
Usage: $(basename "$0") sync [--mode Scan|Fix] [--pattern REGEX] [--backup-dir DIR] [--log-path FILE] [ROOT_DIR ...]
EOF
                return 0
                ;;
            --) shift; pos_roots+=("$@"); break ;;
            -*) echo "Unknown option for sync: $1" >&2; return 1 ;;
            *) pos_roots+=("$1"); shift ;;
        esac
    done

    if [[ "$mode" != "Scan" && "$mode" != "Fix" ]]; then
        echo "Invalid --mode '$mode'. Must be Scan or Fix." >&2
        return 1
    fi
    if [[ ${#pos_roots[@]} -gt 0 ]]; then
        search_roots=("${pos_roots[@]}")
    fi

    mkdir -p "$(dirname "$log_path")"
    [[ "$mode" == "Fix" ]] && mkdir -p "$backup_dir"

    local run_id tmp_dir
    run_id="$(date +%Y%m%d_%H%M%S)"
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "$tmp_dir"' RETURN

    log_msg() {
        local level="$1" message="$2" ts line
        ts="$(date '+%Y-%m-%d %H:%M:%S')"
        line="[$ts] [$run_id] [$level] $message"
        printf '%s\n' "$line" >> "$log_path"
        case "$level" in
            WARN)   printf '\033[33m%s\033[0m\n' "$line" >&2 ;;
            ERROR)  printf '\033[31m%s\033[0m\n' "$line" >&2 ;;
            CHANGE) printf '\033[32m%s\033[0m\n' "$line" ;;
            *)      printf '%s\n' "$line" ;;
        esac
    }

    local zscaler_index="$tmp_dir/zscaler_certs.tsv"
    local zscaler_pem_dir="$tmp_dir/zscaler_pems"
    mkdir -p "$zscaler_pem_dir"
    extract_keychain_zscaler_tsv "$pattern" "$zscaler_pem_dir" "$zscaler_index"

    local zscaler_fps=() zscaler_subjs=()
    while IFS=$'\t' read -r fp subj _; do
        [[ -z "$fp" ]] && continue
        zscaler_fps+=("$fp")
        zscaler_subjs+=("$subj")
    done < "$zscaler_index"

    log_msg "INFO" "Starting Zscaler CA bundle sync in [$mode] mode."
    if [[ ${#zscaler_fps[@]} -eq 0 ]]; then
        log_msg "ERROR" "No certificates matching '$pattern' found in macOS Keychains."
        return 1
    fi

    log_msg "INFO" "Found ${#zscaler_fps[@]} Zscaler certificate(s) in macOS Keychains:"
    for idx in {1..${#zscaler_fps[@]}}; do
        log_msg "INFO" "  - [${zscaler_fps[$idx]}] ${zscaler_subjs[$idx]}"
    done

    local env_file="$tmp_dir/env_bundles.txt"
    : > "$env_file"

    record_bundle_path() {
        local src_tag="$1" var_name="$2" raw_val="$3"
        [[ -n "$raw_val" ]] || return 0
        local expanded="${~raw_val}"
        expanded="${expanded%\"}"
        expanded="${expanded#\"}"
        expanded="${expanded%\'}"
        expanded="${expanded#\'}"
        expanded="${expanded/\$HOME/$HOME}"
        log_msg "INFO" "[$src_tag] $var_name = '$expanded'"
        if [[ -f "$expanded" ]]; then
            local canon
            canon="$(canonical_file "$expanded" || true)"
            [[ -n "$canon" ]] && printf '%s\n' "$canon" >> "$env_file"
        else
            log_msg "WARN" "[$src_tag] $var_name points to a missing or non-file path: '$expanded'"
        fi
    }

    local ca_vars=("REQUESTS_CA_BUNDLE" "SSL_CERT_FILE" "CURL_CA_BUNDLE" "PIP_CERT" "CERT_PATH" "NODE_EXTRA_CA_CERTS" "npm_config_cafile")
    local zsh_profiles=("$HOME/.zshenv" "$HOME/.zprofile" "$HOME/.zshrc")

    for var_name in "${ca_vars[@]}"; do
        local cur_val="${(P)var_name:-}"
        [[ -n "$cur_val" ]] && record_bundle_path "ENV process" "$var_name" "$cur_val"
        for rc_file in "${zsh_profiles[@]}"; do
            [[ -f "$rc_file" ]] || continue
            while IFS= read -r line; do
                if [[ "$line" =~ "^[[:space:]]*(export[[:space:]]+)?${var_name}=(.+)$" ]]; then
                    record_bundle_path "ENV ${rc_file:t}" "$var_name" "${match[2]}"
                fi
            done < "$rc_file"
        done
    done

    if [[ -f "$HOME/.npmrc" ]]; then
        while IFS= read -r line; do
            if [[ "$line" =~ "^[[:space:]]*cafile[[:space:]]*=[[:space:]]*(.+)$" ]]; then
                record_bundle_path "NPMRC" "cafile" "${match[1]}"
            fi
        done < "$HOME/.npmrc"
    fi

    local hb_file="$tmp_dir/homebrew_bundles.txt"
    : > "$hb_file"
    local brew_prefixes=("/opt/homebrew" "/usr/local")
    if command -v brew >/dev/null 2>&1; then
        local active_prefix
        active_prefix="$(brew --prefix 2>/dev/null || true)"
        [[ -n "$active_prefix" ]] && brew_prefixes=("$active_prefix" "${brew_prefixes[@]}")
    fi
    for bp in ${(u)brew_prefixes}; do
        [[ -d "$bp" ]] || continue
        for rel in "etc/ca-certificates/cert.pem" "etc/openssl/cert.pem" "etc/openssl@3/cert.pem" "share/ca-certificates/cacert.pem"; do
            local canon
            canon="$(canonical_file "$bp/$rel" || true)"
            [[ -n "$canon" ]] && printf '%s\n' "$canon" >> "$hb_file"
        done
        for cell_cert in "$bp"/Cellar/ca-certificates/*/*/share/ca-certificates/cacert.pem(N) "$bp"/Cellar/openssl*/*/*/cert.pem(N); do
            local canon
            canon="$(canonical_file "$cell_cert" || true)"
            [[ -n "$canon" ]] && printf '%s\n' "$canon" >> "$hb_file"
        done
    done

    local certifi_file="$tmp_dir/certifi_bundles.txt"
    : > "$certifi_file"
    local py_bins=("$(command -v python3)")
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
        local c_path
        c_path="$("$py_bin" -c 'import certifi; print(certifi.where())' 2>/dev/null || true)"
        if [[ -n "$c_path" ]]; then
            local canon
            canon="$(canonical_file "$c_path" || true)"
            [[ -n "$canon" ]] && printf '%s\n' "$canon" >> "$certifi_file"
        fi
    done

    local candidates_file="$tmp_dir/candidates.txt"
    : > "$candidates_file"
    cat "$env_file" "$hb_file" "$certifi_file" >> "$candidates_file"

    for root in ${(u)search_roots}; do
        [[ -d "$root" ]] || continue
        while IFS= read -r -d '' file_path; do
            local canon
            canon="$(canonical_file "$file_path" || true)"
            [[ -n "$canon" ]] && printf '%s\n' "$canon" >> "$candidates_file"
        done < <(
            find "$root" \
                \( -path '*/.git/*' -o -path '*/__pycache__/*' -o -path '*/node_modules/*' -o -path '*/ZscalerCaSync/Backups/*' \) -prune -o \
                -type f \( \
                    -name 'cacert.pem' -o \
                    -name 'ca-bundle.crt' -o \
                    -name 'ca-bundle.pem' -o \
                    -name 'curl-ca-bundle.crt' -o \
                    -name 'ca-certificates.crt' -o \
                    -name 'cert.pem' -o \
                    \( -path '*/*venv*/*' -o -path '*/env/*' -o -path '*/*conda*/*' -o -path '*/*pyenv*/*' -o -path '*/*poetry*/*' -o -path '*/*virtualenv*/*' \) \
                       \( -name '*ca*.pem' -o -name '*cert*.pem' -o -name '*bundle*.pem' -o -name '*cacert*.pem' -o \
                          -name '*ca*.crt' -o -name '*cert*.crt' -o -name '*bundle*.crt' -o -name '*cacert*.crt' \) \
                \) -print0 2>/dev/null || true
        )
    done

    sort -u "$candidates_file" -o "$candidates_file"

    local env_cnt hb_cnt certifi_cnt total_cnt
    env_cnt="$(sort -u "$env_file" | grep -c . || true)"
    hb_cnt="$(sort -u "$hb_file" | grep -c . || true)"
    certifi_cnt="$(sort -u "$certifi_file" | grep -c . || true)"
    total_cnt="$(grep -c . "$candidates_file" || true)"
    log_msg "INFO" "Discovered $total_cnt candidate CA bundle(s) ($env_cnt env/npmrc, $hb_cnt Homebrew, $certifi_cnt certifi)."

    local missing_bundles=0 updated_bundles=0

    while IFS= read -r bundle_path; do
        [[ -z "$bundle_path" || ! -f "$bundle_path" ]] && continue

        local check_result
        check_result="$(python3 - "$bundle_path" "$zscaler_index" <<'PY'
import base64, hashlib, re, sys

bundle_path, index_path = sys.argv[1], sys.argv[2]
try:
    with open(bundle_path, "r", encoding="utf-8", errors="replace") as f:
        content = f.read()
except Exception as e:
    print(f"ERROR\tFailed reading file: {e}")
    sys.exit(0)

if "-----BEGIN CERTIFICATE-----" not in content:
    print("SKIP\tFile does not contain PEM certificates")
    sys.exit(0)

existing_fps = set()
for block in re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", content, flags=re.DOTALL):
    b64 = "".join(line.strip() for line in block.splitlines() if not line.startswith("-----"))
    if not b64:
        continue
    try:
        der = base64.b64decode(b64, validate=False)
        existing_fps.add(hashlib.sha256(der).hexdigest().upper())
    except Exception:
        pass

missing = []
with open(index_path, "r", encoding="utf-8") as f:
    for line in f:
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 3:
            continue
        fp, subj, pem_file = parts[0], parts[1], parts[2]
        if fp not in existing_fps:
            missing.append((fp, subj, pem_file))

if not missing:
    print("OK")
else:
    print(f"MISSING\t{len(missing)}\t" + ", ".join(m[0] for m in missing))
PY
)"

        local status_tag="${check_result%%$'\t'*}"
        case "$status_tag" in
            OK) log_msg "INFO" "[OK] Already contains Zscaler chain: $bundle_path" ;;
            SKIP) log_msg "WARN" "[SKIP] File does not contain PEM certificates: $bundle_path" ;;
            ERROR) log_msg "ERROR" "Failed processing '$bundle_path': ${check_result#*$'\t'}" ;;
            MISSING)
                local rest="${check_result#*$'\t'}"
                local miss_count="${rest%%$'\t'*}"
                local thumb_list="${rest#*$'\t'}"
                missing_bundles=$((missing_bundles + 1))
                log_msg "WARN" "[MISSING $miss_count] $bundle_path (SHA256: $thumb_list)"

                if [[ "$mode" == "Fix" ]]; then
                    local run_backup_dir="$backup_dir/$run_id"
                    mkdir -p "$run_backup_dir"
                    local safe_name="${bundle_path//\//_}"
                    safe_name="${safe_name#:}"
                    local backup_file="$run_backup_dir/$safe_name"
                    cp -p "$bundle_path" "$backup_file"

                    python3 - "$bundle_path" "$zscaler_index" "$run_id" <<'PY'
import base64, hashlib, re, sys

bundle_path, index_path, run_id = sys.argv[1], sys.argv[2], sys.argv[3]
with open(bundle_path, "r", encoding="utf-8", errors="replace") as f:
    content = f.read()

existing_fps = set()
for block in re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", content, flags=re.DOTALL):
    b64 = "".join(line.strip() for line in block.splitlines() if not line.startswith("-----"))
    if not b64:
        continue
    try:
        der = base64.b64decode(b64, validate=False)
        existing_fps.add(hashlib.sha256(der).hexdigest().upper())
    except Exception:
        pass

additions = []
if content and not content.endswith("\n"):
    additions.append("\n")

with open(index_path, "r", encoding="utf-8") as f:
    for line in f:
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 3:
            continue
        fp, subj, pem_file = parts[0], parts[1], parts[2]
        if fp not in existing_fps:
            with open(pem_file, "r", encoding="utf-8") as pf:
                pem_text = pf.read().strip()
            additions.append(f"# Added by ZscalerCaSync ({run_id}): {subj} [{fp}]\n{pem_text}\n")

with open(bundle_path, "w", encoding="utf-8") as f:
    f.write(content + "".join(additions))
PY
                    updated_bundles=$((updated_bundles + 1))
                    log_msg "CHANGE" "[FIXED] Backed up to '$backup_file' and appended $miss_count cert(s) to '$bundle_path'"
                fi
                ;;
        esac
    done < "$candidates_file"

    log_msg "INFO" "Summary -> Mode: $mode | Bundles with missing certs: $missing_bundles | Bundles updated: $updated_bundles | Log: $log_path"
}

subcmd="${1:-}"
case "$subcmd" in
    build) shift; cmd_build "$@" ;;
    sync)  shift; cmd_sync "$@" ;;
    env)   shift; cmd_env "$@" ;;
    hook)  shift; cmd_hook "$@" ;;
    -h|--help|"") print_main_help ;;
    *) echo "Unknown command: $subcmd" >&2; print_main_help; exit 1 ;;
esac
