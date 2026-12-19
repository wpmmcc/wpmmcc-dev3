#!/usr/bin/env bash
set -euo pipefail

# Extract pinned 27,458 OSS & 7,917 Skill baseline bundles from Git history/objects
# into a server-side directory for `wpmmcc-cloud-api --import-fade-catalog`.
# NEVER writes into `registry/` or `apps/desktop/` so desktop binaries stay slim.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${1:-${WPMMCC_CATALOG_BASELINE_DIR:-${REPO_ROOT}/.cloud-catalog-baseline}}"

OSS_FILE="oss-catalog-27458.json.gz"
OSS_BLOB="0e249f1b7c0ece24fcc8b029536839672b7b78f1"
SKILL_FILE="skill-catalog-7917.json.gz"
SKILL_BLOB="7ea7a563c55c5019716fbd031e5449f7809319e4"

# Guard against accidentally writing baseline dumps back into tracked client/registry paths.
ABS_REPO="$(cd "${REPO_ROOT}" && pwd -P)"
mkdir -p "${OUT_DIR}"
ABS_OUT="$(cd "${OUT_DIR}" && pwd -P)"
case "${ABS_OUT}" in
    "${ABS_REPO}/registry"|"${ABS_REPO}/registry/"*|"${ABS_REPO}/apps/desktop"|"${ABS_REPO}/apps/desktop/"*)
        echo "error: refusing to extract baseline dumps into client/tracked directory: ${ABS_OUT}" >&2
        exit 1
        ;;
esac

extract_blob() {
    local filename="$1"
    local expected_blob="$2"
    local dest="${ABS_OUT}/${filename}"
    local tmp="${dest}.tmp.$$"

    rm -f "${tmp}"
    if git -C "${REPO_ROOT}" cat-file -e "${expected_blob}^{blob}" 2>/dev/null; then
        git -C "${REPO_ROOT}" cat-file blob "${expected_blob}" > "${tmp}"
    elif git -C "${REPO_ROOT}" cat-file -e "953a32e^:registry/${filename}" 2>/dev/null; then
        git -C "${REPO_ROOT}" show "953a32e^:registry/${filename}" > "${tmp}"
    else
        rm -f "${tmp}"
        echo "error: neither pinned blob ${expected_blob} nor 953a32e^:registry/${filename} found in git object store" >&2
        exit 1
    fi

    local actual_blob
    actual_blob="$(git hash-object -t blob "${tmp}")"
    if [[ "${actual_blob}" != "${expected_blob}" ]]; then
        rm -f "${tmp}"
        echo "error: ${filename} blob hash mismatch: expected ${expected_blob}, got ${actual_blob}" >&2
        exit 1
    fi

    chmod 0644 "${tmp}"
    mv -f "${tmp}" "${dest}"
    echo "extracted ${dest} (blob ${actual_blob})"
}

extract_blob "${OSS_FILE}" "${OSS_BLOB}"
extract_blob "${SKILL_FILE}" "${SKILL_BLOB}"
echo "WPMMCC_CATALOG_BASELINE_DIR=${ABS_OUT}"
