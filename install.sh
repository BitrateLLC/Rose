#!/usr/bin/env bash
set -euo pipefail

# Rose Proxy Server (rose) one-click installer / upgrader / uninstaller for Linux.
# Default repository: https://github.com/BitrateLLC/Rose

REPO="${ROSE_REPO:-BitrateLLC/Rose}"
VERSION="${ROSE_VERSION:-}"
INSTALL_DIR="${ROSE_INSTALL_DIR:-/usr/local/bin/Rose}"
INSTALL_DIR="${INSTALL_DIR%/}"
BIN_PATH="${INSTALL_DIR}/rose"
CONFIG_FILE="${INSTALL_DIR}/config.json"
SERVICE_NAME="rose"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
MIN_GLIBC_MAJOR=2
MIN_GLIBC_MINOR=35

RUN_USER="${ROSE_USER:-}"
RUN_GROUP="${ROSE_GROUP:-}"
LOCAL_FILE=""
PURGE=0
SKIP_GLIBC_CHECK=0
NO_START=0
ACTION="install"
TMP_DIR=""

if [[ -t 1 ]]; then
  C_RED='\033[0;31m'
  C_GREEN='\033[0;32m'
  C_YELLOW='\033[0;33m'
  C_BLUE='\033[0;34m'
  C_RESET='\033[0m'
else
  C_RED=''
  C_GREEN=''
  C_YELLOW=''
  C_BLUE=''
  C_RESET=''
fi

info()  { printf "%b[INFO]%b %s\n" "${C_BLUE}" "${C_RESET}" "$*"; }
ok()    { printf "%b[OK]%b   %s\n" "${C_GREEN}" "${C_RESET}" "$*"; }
warn()  { printf "%b[WARN]%b %s\n" "${C_YELLOW}" "${C_RESET}" "$*" >&2; }
err()   { printf "%b[ERR]%b  %s\n" "${C_RED}" "${C_RESET}" "$*" >&2; }
die()   { err "$*"; exit 1; }

cleanup() {
  if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
    rm -rf "${TMP_DIR}"
  fi
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
Rose Server (rose) Deployment Script

USAGE:
  sudo bash install.sh [ACTION] [OPTIONS]

ACTIONS:
  install            Install or upgrade rose into /usr/local/bin/Rose and configure systemd (default)
  upgrade            Alias for install (preserves existing /usr/local/bin/Rose/config.json)
  uninstall          Stop service and remove binary & systemd unit (keeps config.json by default)
  check              Validate /usr/local/bin/Rose/config.json with `rose check`
  status             Show systemd service status
  logs               Follow systemd journal logs for rose

OPTIONS:
  -v, --version VER  Install a specific release tag (e.g. v0.1.0); defaults to latest release
  -r, --repo REPO    GitHub repository in owner/name form (default: BitrateLLC/Rose)
  -d, --dir DIR      Installation directory for binary & config (default: /usr/local/bin/Rose)
  -f, --file PATH    Install offline from a local rose-*.tar.gz archive
  -u, --user USER    System user for rose.service (default: invoking SUDO_USER or current user)
  -g, --group GROUP  System group for rose.service (default: primary group of selected user)
  --purge            (with uninstall) Also remove /usr/local/bin/Rose including config.json
  --no-start         Install files and systemd unit without starting the service
  --skip-glibc-check Skip glibc >= 2.35 compatibility check
  -h, --help         Show this help message

ENVIRONMENT VARIABLES:
  ROSE_VERSION, ROSE_REPO, ROSE_INSTALL_DIR, ROSE_USER, ROSE_GROUP

EXAMPLES:
  curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Rose/main/install.sh | sudo bash
  curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Rose/main/install.sh | sudo bash -s -- --version v0.1.0
  curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Rose/main/install.sh | sudo bash -s -- uninstall
  curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Rose/main/install.sh | sudo bash -s -- uninstall --purge
EOF
}

parse_args() {
  if [[ $# -gt 0 ]]; then
    case "$1" in
      install|upgrade|uninstall|check|status|logs)
        ACTION="$1"
        shift
        ;;
    esac
  fi

  while [[ $# -gt 0 ]]; do
    case "$1" in
      -v|--version)
        [[ $# -ge 2 ]] || die "Missing value for $1"
        VERSION="$2"
        shift 2
        ;;
      -r|--repo)
        [[ $# -ge 2 ]] || die "Missing value for $1"
        REPO="$2"
        shift 2
        ;;
      -d|--dir)
        [[ $# -ge 2 ]] || die "Missing value for $1"
        INSTALL_DIR="${2%/}"
        [[ -n "${INSTALL_DIR}" ]] || die "Install directory cannot be empty"
        BIN_PATH="${INSTALL_DIR}/rose"
        CONFIG_FILE="${INSTALL_DIR}/config.json"
        shift 2
        ;;
      -f|--file)
        [[ $# -ge 2 ]] || die "Missing value for $1"
        LOCAL_FILE="$2"
        shift 2
        ;;
      -u|--user)
        [[ $# -ge 2 ]] || die "Missing value for $1"
        RUN_USER="$2"
        shift 2
        ;;
      -g|--group)
        [[ $# -ge 2 ]] || die "Missing value for $1"
        RUN_GROUP="$2"
        shift 2
        ;;
      --purge)
        PURGE=1
        shift
        ;;
      --no-start)
        NO_START=1
        shift
        ;;
      --skip-glibc-check)
        SKIP_GLIBC_CHECK=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die "Unknown argument: $1 (run with --help)"
        ;;
    esac
  done
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1
}

require_root() {
  if [[ "$(id -u)" -ne 0 ]]; then
    die "Please run this script as root or via sudo."
  fi
}

detect_os_and_arch() {
  local os arch
  os="$(uname -s)"
  [[ "${os}" == "Linux" ]] || die "Unsupported OS '${os}'. Only Linux is supported."

  arch="$(uname -m)"
  case "${arch}" in
    x86_64|amd64)
      PKG_ARCH="linux-amd64"
      ;;
    aarch64|arm64)
      PKG_ARCH="linux-arm64"
      ;;
    *)
      die "Unsupported CPU architecture '${arch}'. Supported: x86_64 (amd64), aarch64 (arm64)."
      ;;
  esac
  info "Detected platform: Linux / ${PKG_ARCH} (${arch})"
}

check_glibc() {
  if [[ "${SKIP_GLIBC_CHECK}" -eq 1 ]]; then
    warn "Skipping glibc compatibility check (--skip-glibc-check)."
    return
  fi

  if ! need_cmd ldd; then
    warn "Could not find 'ldd'; skipping glibc version verification."
    return
  fi

  local ldd_out ver major minor
  ldd_out="$(ldd --version 2>&1 || true)"
  if echo "${ldd_out}" | grep -qi "musl"; then
    die "Detected musl libc (e.g. Alpine Linux). Official release binaries are built against glibc >= ${MIN_GLIBC_MAJOR}.${MIN_GLIBC_MINOR}."
  fi

  ver="$(echo "${ldd_out}" | head -n 1 | grep -oE '[0-9]+\.[0-9]+' | tail -n 1 || true)"
  if [[ -z "${ver}" ]]; then
    warn "Unable to parse glibc version from 'ldd --version'; continuing anyway."
    return
  fi

  major="${ver%%.*}"
  minor="${ver#*.}"
  if (( major < MIN_GLIBC_MAJOR || (major == MIN_GLIBC_MAJOR && minor < MIN_GLIBC_MINOR) )); then
    die "Detected glibc ${ver}, but official release binaries require glibc >= ${MIN_GLIBC_MAJOR}.${MIN_GLIBC_MINOR} (e.g. Ubuntu 22.04+, Debian 12+, Rocky/Alma 9+)."
  fi
  info "Detected glibc ${ver} (>= ${MIN_GLIBC_MAJOR}.${MIN_GLIBC_MINOR})"
}

detect_run_user_group() {
  if [[ -z "${RUN_USER}" ]]; then
    if [[ -n "${SUDO_USER:-}" ]] && id "${SUDO_USER}" >/dev/null 2>&1; then
      RUN_USER="${SUDO_USER}"
    else
      RUN_USER="$(id -un)"
    fi
  fi

  id "${RUN_USER}" >/dev/null 2>&1 || die "User '${RUN_USER}' does not exist."

  if [[ -z "${RUN_GROUP}" ]]; then
    RUN_GROUP="$(id -gn "${RUN_USER}")"
  fi

  if need_cmd getent; then
    getent group "${RUN_GROUP}" >/dev/null 2>&1 || die "Group '${RUN_GROUP}' does not exist."
  fi

  info "Service account: ${RUN_USER}:${RUN_GROUP}"
}

has_systemd() {
  need_cmd systemctl && [[ -d /run/systemd/system ]]
}

http_get() {
  local url="$1"
  local out="$2"
  if need_cmd curl; then
    curl -fsSL --retry 3 --retry-delay 1 -o "${out}" "${url}"
  elif need_cmd wget; then
    wget -qO "${out}" "${url}"
  else
    die "Neither 'curl' nor 'wget' is installed. Please install one and retry."
  fi
}

resolve_latest_version() {
  if [[ -n "${VERSION}" ]]; then
    info "Target version: ${VERSION}"
    return
  fi

  info "Querying latest release for ${REPO}..."
  local tag=""

  # Prefer redirect on /releases/latest first (avoids GitHub REST API 60 req/hr IP rate limit)
  if need_cmd curl; then
    local effective_url
    effective_url="$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" 2>/dev/null || true)"
    if [[ "${effective_url}" == *"/releases/tag/"* ]]; then
      tag="${effective_url##*/releases/tag/}"
      tag="${tag%%\?*}"
    fi
  fi

  # Fallback to GitHub Releases API
  if [[ -z "${tag}" ]]; then
    local api_json="${TMP_DIR}/latest.json"
    if http_get "https://api.github.com/repos/${REPO}/releases/latest" "${api_json}" 2>/dev/null; then
      tag="$(grep -m1 '"tag_name"' "${api_json}" | sed -E 's/.*"tag_name"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/' || true)"
    fi
  fi

  [[ -n "${tag}" ]] || die "Failed to determine latest release version for ${REPO}. Specify one manually with --version vX.Y.Z."
  VERSION="${tag}"
  info "Latest release resolved: ${VERSION}"
}

verify_sha256() {
  local archive="$1"
  local sums_file="$2"
  local archive_name expected actual

  archive_name="$(basename "${archive}")"
  expected="$(awk -v name="${archive_name}" '$2 == name || $2 == "*" name { print $1; exit }' "${sums_file}")"
  [[ -n "${expected}" ]] || die "Checksum entry for '${archive_name}' not found in ${sums_file}."

  if need_cmd sha256sum; then
    actual="$(sha256sum "${archive}" | awk '{print $1}')"
  elif need_cmd shasum; then
    actual="$(shasum -a 256 "${archive}" | awk '{print $1}')"
  else
    warn "Neither 'sha256sum' nor 'shasum' found; skipping checksum verification."
    return
  fi

  if [[ "${actual}" != "${expected}" ]]; then
    die "SHA256 mismatch for ${archive_name}: expected ${expected}, got ${actual}"
  fi
  ok "SHA256 verified: ${archive_name}"
}

download_release() {
  local archive_name="rose-${VERSION}-${PKG_ARCH}.tar.gz"
  local base_url="https://github.com/${REPO}/releases/download/${VERSION}"
  local archive_path="${TMP_DIR}/${archive_name}"
  local sums_path="${TMP_DIR}/SHA256SUMS.txt"

  info "Downloading ${base_url}/${archive_name}..."
  http_get "${base_url}/${archive_name}" "${archive_path}" \
    || die "Failed to download ${base_url}/${archive_name}"

  info "Downloading SHA256SUMS.txt..."
  if http_get "${base_url}/SHA256SUMS.txt" "${sums_path}" 2>/dev/null; then
    verify_sha256 "${archive_path}" "${sums_path}"
  elif http_get "${base_url}/${archive_name}.sha256" "${sums_path}" 2>/dev/null; then
    verify_sha256 "${archive_path}" "${sums_path}"
  else
    warn "Checksum file not found in release ${VERSION}; continuing without SHA256 verification."
  fi

  DOWNLOADED_ARCHIVE="${archive_path}"
}

write_systemd_unit() {
  local cap_block=""
  if [[ "${RUN_USER}" != "root" ]]; then
    cap_block=$'AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\nNoNewPrivileges=true'
  else
    cap_block=$'NoNewPrivileges=true'
  fi

  cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=Rose Proxy Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
Group=${RUN_GROUP}
WorkingDirectory=${INSTALL_DIR}
${cap_block}
LimitNOFILE=65536
ExecStartPre=${BIN_PATH} check -c ${CONFIG_FILE}
ExecStart=${BIN_PATH} run -c ${CONFIG_FILE}
Restart=on-failure
RestartSec=3s

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "${SERVICE_FILE}"
  ok "Wrote systemd unit: ${SERVICE_FILE} (User=${RUN_USER}, Group=${RUN_GROUP})"
}

do_install() {
  require_root
  detect_os_and_arch
  check_glibc
  detect_run_user_group
  need_cmd tar || die "'tar' is required but not installed."

  TMP_DIR="$(mktemp -d)"

  local archive_path=""
  if [[ -n "${LOCAL_FILE}" ]]; then
    [[ -f "${LOCAL_FILE}" ]] || die "Local archive not found: ${LOCAL_FILE}"
    archive_path="${LOCAL_FILE}"
    info "Using local archive: ${archive_path}"
  else
    resolve_latest_version
    download_release
    archive_path="${DOWNLOADED_ARCHIVE}"
  fi

  local extract_dir="${TMP_DIR}/extract"
  mkdir -p "${extract_dir}"
  tar -xzf "${archive_path}" -C "${extract_dir}"

  local found_bin found_example
  found_bin="$(find "${extract_dir}" -maxdepth 3 -type f -name "rose" | head -n 1 || true)"
  [[ -n "${found_bin}" ]] || die "Could not find 'rose' binary inside archive."
  found_example="$(find "${extract_dir}" -maxdepth 3 -type f -name "config.example.json" | head -n 1 || true)"

  # Backup existing binary for rollback on failure
  local backup_bin=""
  local is_upgrade=0
  if [[ -x "${BIN_PATH}" ]]; then
    is_upgrade=1
    backup_bin="${TMP_DIR}/rose.backup"
    cp -p "${BIN_PATH}" "${backup_bin}"
    info "Existing installation detected; performing in-place upgrade."
  fi

  mkdir -p "${INSTALL_DIR}"
  chown "${RUN_USER}:${RUN_GROUP}" "${INSTALL_DIR}"
  chmod 0755 "${INSTALL_DIR}"

  install -m 0755 "${found_bin}" "${BIN_PATH}.new"
  chown "${RUN_USER}:${RUN_GROUP}" "${BIN_PATH}.new"
  mv -f "${BIN_PATH}.new" "${BIN_PATH}"
  ok "Installed binary: ${BIN_PATH} ($("${BIN_PATH}" --version 2>/dev/null || echo 'unknown'))"

  if [[ -n "${found_example}" ]]; then
    install -m 0640 "${found_example}" "${INSTALL_DIR}/config.example.json"
    chown "${RUN_USER}:${RUN_GROUP}" "${INSTALL_DIR}/config.example.json"
  fi

  local created_default_config=0
  if [[ ! -f "${CONFIG_FILE}" ]]; then
    cat > "${CONFIG_FILE}" <<'EOF'
{
  "routing": {
    "connect_timeout_secs": 15,
    "rules": [
      { "cidr": "127.0.0.0/8", "action": "reject" },
      { "cidr": "::1/128", "action": "reject" },
      { "port": 25, "action": "reject" }
    ]
  },
  "inbounds": []
}
EOF
    chmod 0640 "${CONFIG_FILE}"
    chown "${RUN_USER}:${RUN_GROUP}" "${CONFIG_FILE}"
    created_default_config=1
    ok "Created empty initial config (no exposed nodes): ${CONFIG_FILE}"
  else
    info "Preserving existing config: ${CONFIG_FILE}"
  fi

  # Validate configuration before restarting service; rollback binary if upgrade broke config check
  if [[ -f "${CONFIG_FILE}" ]]; then
    if ! "${BIN_PATH}" check -c "${CONFIG_FILE}"; then
      if [[ "${is_upgrade}" -eq 1 && -n "${backup_bin}" ]]; then
        warn "Configuration check failed with new binary; rolling back to previous version."
        install -m 0755 "${backup_bin}" "${BIN_PATH}.rollback"
        mv -f "${BIN_PATH}.rollback" "${BIN_PATH}"
      fi
      die "Configuration check failed for ${CONFIG_FILE}. Fix the config and re-run."
    fi
    ok "Configuration validated."
  fi

  if has_systemd; then
    write_systemd_unit
    systemctl daemon-reload
    systemctl enable "${SERVICE_NAME}" >/dev/null
    if [[ "${NO_START}" -eq 1 ]]; then
      info "Skipping service start (--no-start)."
    else
      systemctl restart "${SERVICE_NAME}"
      sleep 1
      if systemctl is-active --quiet "${SERVICE_NAME}"; then
        ok "Service '${SERVICE_NAME}' is active and running."
      else
        err "Service '${SERVICE_NAME}' failed to stay active. Recent logs:"
        journalctl -u "${SERVICE_NAME}" -n 30 --no-pager >&2 || true
        exit 1
      fi
    fi
  else
    warn "systemd is not running on this host; skipped unit installation."
    info "Run manually with: ${BIN_PATH} run -c ${CONFIG_FILE}"
  fi

  echo ""
  ok "Rose installation complete!"
  if [[ "${created_default_config}" -eq 1 ]]; then
    info "Initial config has an empty 'inbounds' list (no ports opened by default)."
    info "Reference examples are saved at: ${INSTALL_DIR}/config.example.json"
    echo "  Add your own nodes, then validate and restart:"
    echo "    sudo \${EDITOR:-vi} ${CONFIG_FILE}"
    echo "    sudo ${BIN_PATH} check -c ${CONFIG_FILE} && sudo systemctl restart ${SERVICE_NAME}"
  fi
  echo "  Useful commands:"
  echo "    sudo systemctl status ${SERVICE_NAME}"
  echo "    sudo journalctl -u ${SERVICE_NAME} -f"
  echo "    sudo ${BIN_PATH} check -c ${CONFIG_FILE}"
}

do_uninstall() {
  require_root
  info "Uninstalling Rose..."

  if has_systemd; then
    if systemctl list-unit-files "${SERVICE_NAME}.service" >/dev/null 2>&1; then
      systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
      systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
    fi
  fi

  if [[ -f "${SERVICE_FILE}" ]]; then
    rm -f "${SERVICE_FILE}"
    ok "Removed ${SERVICE_FILE}"
  fi

  if has_systemd; then
    systemctl daemon-reload 2>/dev/null || true
    systemctl reset-failed "${SERVICE_NAME}" 2>/dev/null || true
  fi

  if [[ -f "${BIN_PATH}" ]]; then
    rm -f "${BIN_PATH}"
    ok "Removed ${BIN_PATH}"
  else
    info "Binary ${BIN_PATH} not found (already removed)."
  fi

  if [[ "${PURGE}" -eq 1 ]]; then
    if [[ -n "${INSTALL_DIR}" && "${INSTALL_DIR}" != "/" && -d "${INSTALL_DIR}" ]]; then
      rm -rf "${INSTALL_DIR}"
      ok "Purged directory: ${INSTALL_DIR}"
    fi
  else
    if [[ -f "${CONFIG_FILE}" ]]; then
      info "Preserved config: ${CONFIG_FILE} (pass --purge to remove ${INSTALL_DIR})."
    elif [[ -d "${INSTALL_DIR}" ]]; then
      rmdir "${INSTALL_DIR}" 2>/dev/null || true
    fi
  fi

  ok "Rose uninstalled."
}

do_check() {
  [[ -x "${BIN_PATH}" ]] || die "Binary not found at ${BIN_PATH}."
  "${BIN_PATH}" check -c "${CONFIG_FILE}"
}

do_status() {
  has_systemd || die "systemd is not active on this host."
  systemctl status "${SERVICE_NAME}" --no-pager
}

do_logs() {
  has_systemd || die "systemd is not active on this host."
  journalctl -u "${SERVICE_NAME}" -n 100 -f
}

main() {
  parse_args "$@"
  case "${ACTION}" in
    install|upgrade) do_install ;;
    uninstall)       do_uninstall ;;
    check)           do_check ;;
    status)          do_status ;;
    logs)            do_logs ;;
    *)               die "Unsupported action: ${ACTION}" ;;
  esac
}

main "$@"
