#!/bin/sh
set -eu

REPO="ardiandideyashidiq/dumprs"
BIN_NAME="dumprs"
VERSION="${DUMPRS_VERSION:-nightly}"
INSTALL_DIR="${DUMPRS_INSTALL_DIR:-}"
WORK_DIR=""
TMP_BIN=""

say() {
    printf '%s\n' "$*"
}

err() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || err "required command not found: $1"
}

detect_arch() {
    os="$(uname -s)"
    case "$os" in
        Linux) ;;
        *) err "unsupported OS: $os (prebuilt binaries are currently available for Linux only)" ;;
    esac

    arch="$(uname -m)"
    case "$arch" in
        x86_64 | amd64) printf '%s' "x86_64" ;;
        aarch64 | arm64) printf '%s' "aarch64" ;;
        *) err "unsupported architecture: $arch (supported: x86_64, aarch64)" ;;
    esac
}

verify_checksum() {
    checksum_file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        (cd "$WORK_DIR" && sha256sum -c "$checksum_file" >/dev/null) \
            || err "checksum verification failed for $checksum_file"
        say "Verified SHA-256 checksum."
    elif command -v shasum >/dev/null 2>&1; then
        (cd "$WORK_DIR" && shasum -a 256 -c "$checksum_file" >/dev/null) \
            || err "checksum verification failed for $checksum_file"
        say "Verified SHA-256 checksum."
    else
        say "warning: sha256sum/shasum not found; skipping checksum verification"
    fi
}

cleanup() {
    if [ -n "$TMP_BIN" ] && [ -e "$TMP_BIN" ]; then
        rm -f "$TMP_BIN"
    fi
    if [ -n "$WORK_DIR" ] && [ -d "$WORK_DIR" ]; then
        rm -rf "$WORK_DIR"
    fi
}

main() {
    need_cmd curl
    need_cmd tar
    need_cmd uname
    need_cmd mktemp
    need_cmd mkdir
    need_cmd cp
    need_cmd chmod
    need_cmd mv

    if [ -z "$INSTALL_DIR" ]; then
        [ -n "${HOME:-}" ] || err "HOME is not set; specify DUMPRS_INSTALL_DIR explicitly"
        INSTALL_DIR="${HOME}/.local/bin"
    fi

    arch="$(detect_arch)"
    asset="${BIN_NAME}-linux-${arch}.tar.gz"
    checksum_asset="${asset}.sha256"

    if [ "$VERSION" = "latest" ]; then
        base_url="https://github.com/${REPO}/releases/latest/download"
    else
        base_url="https://github.com/${REPO}/releases/download/${VERSION}"
    fi

    WORK_DIR="$(mktemp -d)"
    trap cleanup EXIT INT TERM

    say "Downloading ${asset} (${VERSION})..."
    curl -fsSL --proto '=https' --tlsv1.2 -o "${WORK_DIR}/${asset}" "${base_url}/${asset}" \
        || err "failed to download ${base_url}/${asset}"
    curl -fsSL --proto '=https' --tlsv1.2 -o "${WORK_DIR}/${checksum_asset}" "${base_url}/${checksum_asset}" \
        || err "failed to download ${base_url}/${checksum_asset}"

    verify_checksum "$checksum_asset"

    tar -xzf "${WORK_DIR}/${asset}" -C "$WORK_DIR" \
        || err "failed to extract ${asset}"

    [ -f "${WORK_DIR}/${BIN_NAME}" ] || err "archive did not contain expected binary: ${BIN_NAME}"

    mkdir -p "$INSTALL_DIR"
    TMP_BIN="${INSTALL_DIR}/.${BIN_NAME}.tmp.$$"
    cp "${WORK_DIR}/${BIN_NAME}" "$TMP_BIN"
    chmod 0755 "$TMP_BIN"
    mv -f "$TMP_BIN" "${INSTALL_DIR}/${BIN_NAME}"
    TMP_BIN=""

    say "Installed ${BIN_NAME} to ${INSTALL_DIR}/${BIN_NAME}"

    case ":${PATH:-}:" in
        *":${INSTALL_DIR}:"*) ;;
        *)
            say ""
            say "Note: ${INSTALL_DIR} is not in your PATH."
            say "Add it by running (or appending to your shell profile):"
            say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
            ;;
    esac
}

main "$@"
