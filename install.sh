#!/usr/bin/env bash
set -euo pipefail

# Rose Proxy Server (rose) one-click installer / upgrader / uninstaller for Linux.
# Supports both Standalone mode (like sing-box) and Panel Agent mode (like xboard-node).
# Default repository: https://github.com/BitrateLLC/Rose

REPO="${ROSE_REPO:-BitrateLLC/Rose}"
VERSION="${ROSE_VERSION:-}"
INSTALL_DIR="${ROSE_INSTALL_DIR:-/usr/local/bin/Rose}"
INSTALL_DIR="${INSTALL_DIR%/}"
BIN_PATH="${INSTALL_DIR}/rose"
SYMLINK_PATH="/usr/local/bin/rose"
CONFIG_FILE="${INSTALL_DIR}/config.json"
AGENT_CONFIG_FILE="${INSTALL_DIR}/agent.json"
STATE_DIR="${INSTALL_DIR}/state"
SNAPSHOT_FILE="${STATE_DIR}/snapshot.json"
SERVICE_NAME="rose"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
MIN_GLIBC_MAJOR=2
MIN_GLIBC_MINOR=35

MODE="${ROSE_MODE:-}"                 # standalone | agent (auto-detected on upgrade if omitted)
EDITION="${ROSE_EDITION:-}"           # full | standalone (auto-selected from mode if omitted)
EDITION_EXPLICIT=0
[[ -n "${EDITION}" ]] && EDITION_EXPLICIT=1

PANEL_URL="${ROSE_PANEL_URL:-}"
MACHINE_ID="${ROSE_MACHINE_ID:-}"
PANEL_TOKEN="${ROSE_TOKEN:-}"
REPORT_INTERVAL="${ROSE_REPORT_INTERVAL:-30}"
CA_CERT_PATH="${ROSE_CA_CERT:-}"
INSECURE_SKIP_VERIFY="${ROSE_INSECURE_SKIP_VERIFY:-0}"

RUN_USER="${ROSE_USER:-}"
RUN_GROUP="${ROSE_GROUP:-}"
LOCAL_FILE=""
PURGE=0
SKIP_GLIBC_CHECK=0
NO_START=0
ACTION="install"
TMP_DIR=""
DOWNLOADED_ARCHIVE=""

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
ok()    { printf "%b[INFO]%b %s\n" "${C_GREEN}" "${C_RESET}" "$*"; }
warn()  { printf "%b[WARN]%b %s\n" "${C_YELLOW}" "${C_RESET}" "$*" >&2; }
err()   { printf "%b[ERROR]%b %s\n" "${C_RED}" "${C_RESET}" "$*" >&2; }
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
  upgrade            Alias for install (preserves existing mode and config/agent.json)
  uninstall          Stop service and remove binary & systemd unit (keeps configs by default)
  check              Validate /usr/local/bin/Rose/config.json with `rose check`
  status             Show systemd service status
  logs               Follow systemd journal logs for rose

GENERAL OPTIONS:
  -m, --mode MODE          Deployment mode: 'standalone' or 'agent'
                           (default: auto-detected from panel flags or existing service, else 'standalone')
  --edition EDITION        Release archive edition: 'standalone' (smaller, no agent) or 'full' (standalone + agent)
                           (default: 'full' for agent mode, 'standalone' for standalone mode)
  -v, --version VER        Install a specific release tag (e.g. v0.2.0); defaults to latest release
  -r, --repo REPO          GitHub repository in owner/name form (default: BitrateLLC/Rose)
  -d, --dir DIR            Installation directory for binary & configs (default: /usr/local/bin/Rose)
  -f, --file PATH          Install offline from a local rose-*.tar.gz archive
  -u, --user USER          System user for rose.service (default: invoking SUDO_USER or current user)
  -g, --group GROUP        System group for rose.service (default: primary group of selected user)
  --purge                  (with uninstall) Also remove /usr/local/bin/Rose including all configs & snapshots
  --no-start               Install files and systemd unit without starting the service
  --skip-glibc-check       Skip glibc >= 2.35 compatibility check
  -h, --help               Show this help message

AGENT MODE OPTIONS (implies --mode agent):
  --panel-url, --panel URL Panel WebSocket URL (e.g. wss://panel.example.com/api/v1/agent/ws)
  --machine-id ID          Unique machine identifier registered in the panel (e.g. hk-01)
  --token TOKEN            Shared machine authentication token
  --report-interval SECS   Metrics reporting interval in seconds (default: 30)
  --ca-cert PATH           Optional custom PEM CA bundle path for wss:// verification
  --insecure-skip-verify   Skip TLS certificate verification (for self-signed dev panels only)

ENVIRONMENT VARIABLES:
  ROSE_MODE, ROSE_EDITION, ROSE_VERSION, ROSE_REPO, ROSE_INSTALL_DIR,
  ROSE_USER, ROSE_GROUP, ROSE_PANEL_URL, ROSE_MACHINE_ID, ROSE_TOKEN,
  ROSE_REPORT_INTERVAL, ROSE_CA_CERT, ROSE_INSECURE_SKIP_VERIFY

EXAMPLES:
  # 1. Standalone mode (installs slim rose-standalone binary)
  curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Rose/main/install.sh | sudo bash

  # 2. Standalone mode with full binary (includes agent subcommand for later switching)
  curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Rose/main/install.sh | sudo bash -s -- --edition full

  # 3. Panel Agent mode one-click deployment
  curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Rose/main/install.sh | sudo bash -s -- \
    --mode agent \
    --panel-url wss://panel.example.com/api/v1/agent/ws \
    --machine-id hk-01 \
    --token your-machine-secret

  # 4. In-place upgrade (auto-preserves standalone/agent mode & configs)
  curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Rose/main/install.sh | sudo bash -s -- upgrade

  # 5. Uninstall (add --purge to remove /usr/local/bin/Rose completely)
  curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Rose/main/install.sh | sudo bash -s -- uninstall
EOF
}

update_install_paths() {
  BIN_PATH="${INSTALL_DIR}/rose"
  CONFIG_FILE="${INSTALL_DIR}/config.json"
  AGENT_CONFIG_FILE="${INSTALL_DIR}/agent.json"
  STATE_DIR="${INSTALL_DIR}/state"
  SNAPSHOT_FILE="${STATE_DIR}/snapshot.json"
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
      -m|--mode)
        [[ $# -ge 2 ]] || die "Missing value for $1"
        MODE="$2"
        shift 2
        ;;
      --edition)
        [[ $# -ge 2 ]] || die "Missing value for $1"
        EDITION="$2"
        EDITION_EXPLICIT=1
        shift 2
        ;;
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
        update_install_paths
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
      --panel-url|--panel)
        [[ $# -ge 2 ]] || die "Missing value for $1"
        PANEL_URL="$2"
        shift 2
        ;;
      --machine-id)
        [[ $# -ge 2 ]] || die "Missing value for $1"
        MACHINE_ID="$2"
        shift 2
        ;;
      --token)
        [[ $# -ge 2 ]] || die "Missing value for $1"
        PANEL_TOKEN="$2"
        shift 2
        ;;
      --report-interval)
        [[ $# -ge 2 ]] || die "Missing value for $1"
        REPORT_INTERVAL="$2"
        shift 2
        ;;
      --ca-cert)
        [[ $# -ge 2 ]] || die "Missing value for $1"
        CA_CERT_PATH="$2"
        shift 2
        ;;
      --insecure-skip-verify)
        INSECURE_SKIP_VERIFY=1
        shift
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

json_escape() {
  local s="$1" out="" i ch
  for (( i = 0; i < ${#s}; i++ )); do
    ch="${s:i:1}"
    case "${ch}" in
      '\')   out+='\\' ;;
      '"')   out+='\"' ;;
      $'\t') out+='\t' ;;
      $'\r') out+='\r' ;;
      $'\n') out+='\n' ;;
      *)     out+="${ch}" ;;
    esac
  done
  printf '%s' "${out}"
}

resolve_mode_and_edition() {
  # Auto-detect mode if not explicitly specified:
  # 1. Any panel flag implies agent mode.
  # 2. Existing systemd unit running `rose agent` preserves agent mode on upgrade.
  # 3. Default to standalone mode.
  if [[ -z "${MODE}" ]]; then
    if [[ -n "${PANEL_URL}" || -n "${MACHINE_ID}" || -n "${PANEL_TOKEN}" ]]; then
      MODE="agent"
    elif [[ -f "${SERVICE_FILE}" ]] && grep -Eq 'ExecStart=.*rose[[:space:]]+run[[:space:]]+(-m|--mode)(=|[[:space:]]+)agent([[:space:]]|$)' "${SERVICE_FILE}"; then
      MODE="agent"
      info "Detected existing systemd unit in 'agent' mode; preserving mode."
    else
      MODE="standalone"
    fi
  fi

  case "${MODE}" in
    standalone|agent) ;;
    *) die "Invalid --mode '${MODE}'. Expected 'standalone' or 'agent'." ;;
  esac

  if [[ -z "${EDITION}" ]]; then
    if [[ "${MODE}" == "agent" ]]; then
      EDITION="full"
    else
      EDITION="standalone"
    fi
  fi

  case "${EDITION}" in
    full|standalone) ;;
    *) die "Invalid --edition '${EDITION}'. Expected 'full' or 'standalone'." ;;
  esac

  if [[ "${MODE}" == "agent" && "${EDITION}" == "standalone" ]]; then
    die "Agent mode requires --edition full (the standalone edition compiles out rose-agent)."
  fi

  if [[ "${MODE}" == "agent" ]]; then
    [[ "${REPORT_INTERVAL}" =~ ^[1-9][0-9]*$ ]] \
      || die "Invalid --report-interval '${REPORT_INTERVAL}'; must be a positive integer."
  fi

  info "Deployment mode: ${MODE} (release edition: ${EDITION})"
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
  if [[ "${ldd_out,,}" == *"musl"* ]]; then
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
  elif need_cmd openssl; then
    actual="$(openssl dgst -sha256 "${archive}" | awk '{print $NF}')"
  else
    die "No SHA256 tool found ('sha256sum', 'shasum', or 'openssl' is required to verify release integrity)."
  fi

  if [[ "${actual,,}" != "${expected,,}" ]]; then
    die "SHA256 mismatch for ${archive_name}: expected ${expected}, got ${actual}"
  fi
  ok "SHA256 verified: ${archive_name}"
}

download_release() {
  local base_url="https://github.com/${REPO}/releases/download/${VERSION}"
  local archive_name
  if [[ "${EDITION}" == "standalone" ]]; then
    archive_name="rose-standalone-${VERSION}-${PKG_ARCH}.tar.gz"
  else
    archive_name="rose-${VERSION}-${PKG_ARCH}.tar.gz"
  fi

  local archive_path="${TMP_DIR}/${archive_name}"
  local sums_path="${TMP_DIR}/SHA256SUMS.txt"

  info "Downloading ${base_url}/${archive_name}..."
  if ! http_get "${base_url}/${archive_name}" "${archive_path}" 2>/dev/null; then
    if [[ "${EDITION}" == "standalone" && "${EDITION_EXPLICIT}" -eq 0 ]]; then
      warn "Standalone archive '${archive_name}' not found in release ${VERSION}; falling back to full edition."
      archive_name="rose-${VERSION}-${PKG_ARCH}.tar.gz"
      archive_path="${TMP_DIR}/${archive_name}"
      info "Downloading ${base_url}/${archive_name}..."
      http_get "${base_url}/${archive_name}" "${archive_path}" \
        || die "Failed to download ${base_url}/${archive_name}"
    else
      die "Failed to download ${base_url}/${archive_name}"
    fi
  fi

  info "Downloading SHA256SUMS.txt..."
  if http_get "${base_url}/SHA256SUMS.txt" "${sums_path}" 2>/dev/null; then
    verify_sha256 "${archive_path}" "${sums_path}"
  elif http_get "${base_url}/${archive_name}.sha256" "${sums_path}" 2>/dev/null; then
    verify_sha256 "${archive_path}" "${sums_path}"
  else
    die "Failed to download SHA256 checksum manifest for release ${VERSION}; aborting installation."
  fi

  DOWNLOADED_ARCHIVE="${archive_path}"
}

write_agent_config_to() {
  local dest="$1"
  local url_esc id_esc tok_esc snap_esc ca_json insecure_json
  url_esc="$(json_escape "$2")"
  id_esc="$(json_escape "$3")"
  tok_esc="$(json_escape "$4")"
  snap_esc="$(json_escape "${SNAPSHOT_FILE}")"

  if [[ -n "${CA_CERT_PATH}" ]]; then
    ca_json="\"$(json_escape "${CA_CERT_PATH}")\""
  else
    ca_json="null"
  fi

  if [[ "${INSECURE_SKIP_VERIFY}" == "1" || "${INSECURE_SKIP_VERIFY}" == "true" ]]; then
    insecure_json="true"
  else
    insecure_json="false"
  fi

  cat > "${dest}" <<EOF
{
  "panel_url": "${url_esc}",
  "machine_id": "${id_esc}",
  "token": "${tok_esc}",
  "report_interval_secs": ${REPORT_INTERVAL},
  "snapshot_path": "${snap_esc}",
  "ca_cert_path": ${ca_json},
  "insecure_skip_verify": ${insecure_json}
}
EOF
}

write_systemd_unit() {
  local cap_block="" exec_block="" desc=""
  if [[ "${RUN_USER}" != "root" ]]; then
    cap_block=$'AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\nNoNewPrivileges=true'
  else
    cap_block=$'NoNewPrivileges=true'
  fi

  if [[ "${MODE}" == "agent" ]]; then
    desc="Rose Proxy Server (Panel Agent Mode)"
    exec_block="ExecStartPre=${BIN_PATH} check -m agent -c ${AGENT_CONFIG_FILE}"$'\n'"ExecStart=${BIN_PATH} run -m agent -c ${AGENT_CONFIG_FILE}"
  else
    desc="Rose Proxy Server (Standalone Mode)"
    exec_block="ExecStartPre=${BIN_PATH} check -m standalone -c ${CONFIG_FILE}"$'\n'"ExecStart=${BIN_PATH} run -m standalone -c ${CONFIG_FILE}"
  fi

  cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=${desc}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
Group=${RUN_GROUP}
WorkingDirectory=${INSTALL_DIR}
${cap_block}
LimitNOFILE=1048576
${exec_block}
Restart=on-failure
RestartSec=3s

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "${SERVICE_FILE}"
  ok "Wrote systemd unit: ${SERVICE_FILE} (Mode=${MODE}, User=${RUN_USER}, Group=${RUN_GROUP})"
}

replace_literal_in_file() {
  local file="$1"
  local find_str="$2"
  local repl_str="$3"
  local out_tmp="${TMP_DIR}/literal_replace.tmp"
  FIND_STR="${find_str}" REPL_STR="${repl_str}" awk '
    BEGIN { f = ENVIRON["FIND_STR"]; r = ENVIRON["REPL_STR"]; fl = length(f); }
    {
      line = $0; out = "";
      while (fl > 0 && (i = index(line, f)) > 0) {
        out = out substr(line, 1, i - 1) r;
        line = substr(line, i + fl);
      }
      print out line;
    }
  ' "${file}" > "${out_tmp}"
  mv -f "${out_tmp}" "${file}"
}

rollback_upgrade() {
  local is_upgrade="$1"
  local backup_bin="$2"
  local backup_service="${3:-}"
  local backup_agent="${4:-}"
  local was_active="${5:-0}"
  local orig_dir_owner="${6:-}"
  if [[ "${is_upgrade}" -ne 1 ]]; then
    return
  fi
  warn "Rolling back previous Rose installation..."
  if [[ -n "${backup_bin}" && -f "${backup_bin}" ]]; then
    install -o root -g root -m 0755 "${backup_bin}" "${BIN_PATH}.rollback"
    mv -f "${BIN_PATH}.rollback" "${BIN_PATH}"
  fi
  if [[ -n "${backup_agent}" && -f "${backup_agent}" ]]; then
    install -o root -g "${RUN_GROUP}" -m 0640 "${backup_agent}" "${AGENT_CONFIG_FILE}.rollback"
    mv -f "${AGENT_CONFIG_FILE}.rollback" "${AGENT_CONFIG_FILE}"
  fi
  if [[ -n "${orig_dir_owner}" && -d "${INSTALL_DIR}" ]]; then
    chown "${orig_dir_owner}" "${INSTALL_DIR}" 2>/dev/null || true
  fi
  if [[ -n "${backup_service}" && -f "${backup_service}" ]]; then
    install -o root -g root -m 0644 "${backup_service}" "${SERVICE_FILE}.rollback"
    mv -f "${SERVICE_FILE}.rollback" "${SERVICE_FILE}"
    if has_systemd; then
      systemctl daemon-reload >/dev/null 2>&1 || true
    fi
  fi
  if [[ "${was_active}" -eq 1 ]] && has_systemd; then
    systemctl restart "${SERVICE_NAME}" >/dev/null 2>&1 || true
  fi
}

do_install() {
  require_root
  resolve_mode_and_edition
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

  local found_bin found_example found_agent_example
  found_bin="$(find "${extract_dir}" -maxdepth 3 -type f -name "rose" | head -n 1 || true)"
  [[ -n "${found_bin}" ]] || die "Could not find 'rose' binary inside archive."
  found_example="$(find "${extract_dir}" -maxdepth 3 -type f -name "config.example.json" | head -n 1 || true)"
  found_agent_example="$(find "${extract_dir}" -maxdepth 3 -type f -name "agent.example.json" | head -n 1 || true)"

  # Backup existing binary, unit, directory owner, and agent config for full transactional rollback on failure
  local backup_bin=""
  local backup_service=""
  local backup_agent=""
  local orig_dir_owner=""
  local was_active=0
  local is_upgrade=0
  local migrated_legacy_snapshot=0
  if [[ -x "${BIN_PATH}" ]]; then
    is_upgrade=1
    backup_bin="${TMP_DIR}/rose.backup"
    cp -p "${BIN_PATH}" "${backup_bin}"
    if [[ -d "${INSTALL_DIR}" ]]; then
      orig_dir_owner="$(stat -c '%u:%g' "${INSTALL_DIR}" 2>/dev/null || true)"
    fi
    if [[ -f "${SERVICE_FILE}" ]]; then
      backup_service="${TMP_DIR}/rose.service.backup"
      cp -p "${SERVICE_FILE}" "${backup_service}"
    fi
    if [[ -f "${AGENT_CONFIG_FILE}" ]]; then
      backup_agent="${TMP_DIR}/agent.json.backup"
      cp -p "${AGENT_CONFIG_FILE}" "${backup_agent}"
    fi
    if has_systemd && systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
      was_active=1
    fi
    info "Existing installation detected; performing in-place upgrade."
  fi

  # Keep install directory and binary owned by root:root (0755) so non-root service accounts
  # cannot replace the binary invoked by root-run maintenance commands.
  mkdir -p "${INSTALL_DIR}"
  chown root:root "${INSTALL_DIR}"
  chmod 0755 "${INSTALL_DIR}"

  install -o root -g root -m 0755 "${found_bin}" "${BIN_PATH}.new"
  mv -f "${BIN_PATH}.new" "${BIN_PATH}"
  ok "Installed binary: ${BIN_PATH} ($("${BIN_PATH}" --version 2>/dev/null || echo 'unknown'))"

  if [[ "${BIN_PATH}" != "${SYMLINK_PATH}" ]]; then
    mkdir -p "$(dirname "${SYMLINK_PATH}")"
    ln -sfn "${BIN_PATH}" "${SYMLINK_PATH}"
    ok "Linked command in PATH: ${SYMLINK_PATH} -> ${BIN_PATH}"
  fi

  if [[ -n "${found_example}" ]]; then
    install -o root -g "${RUN_GROUP}" -m 0640 "${found_example}" "${INSTALL_DIR}/config.example.json"
  fi
  if [[ -n "${found_agent_example}" ]]; then
    install -o root -g "${RUN_GROUP}" -m 0640 "${found_agent_example}" "${INSTALL_DIR}/agent.example.json"
  fi

  local created_default_config=0
  local created_placeholder_agent_config=0

  if [[ "${MODE}" == "agent" ]]; then
    # Dedicated writable state directory for agent snapshots (0750, owned by service account).
    mkdir -p "${STATE_DIR}"
    chown "${RUN_USER}:${RUN_GROUP}" "${STATE_DIR}"
    chmod 0750 "${STATE_DIR}"
    # Copy legacy snapshot into STATE_DIR first; only delete the legacy file AFTER upgrade/restart succeeds.
    if [[ -f "${INSTALL_DIR}/snapshot.json" && ! -f "${SNAPSHOT_FILE}" ]]; then
      install -o "${RUN_USER}" -g "${RUN_GROUP}" -m 0600 "${INSTALL_DIR}/snapshot.json" "${SNAPSHOT_FILE}"
      migrated_legacy_snapshot=1
    elif [[ -f "${SNAPSHOT_FILE}" ]]; then
      chown "${RUN_USER}:${RUN_GROUP}" "${SNAPSHOT_FILE}"
      chmod 0600 "${SNAPSHOT_FILE}"
    fi

    # Verify the installed binary actually includes the `agent` feature (avoid SIGPIPE under pipefail).
    local help_out
    help_out="$("${BIN_PATH}" --help 2>/dev/null || true)"
    if [[ "${help_out}" != *"standalone|agent"* ]]; then
      rollback_upgrade "${is_upgrade}" "${backup_bin}" "${backup_service}" "${backup_agent}" "${was_active}" "${orig_dir_owner}"
      die "Installed rose binary was built without the 'agent' feature (standalone-only). Use the full release archive for agent mode."
    fi

    if [[ -n "${PANEL_URL}" || -n "${MACHINE_ID}" || -n "${PANEL_TOKEN}" ]]; then
      [[ -n "${PANEL_URL}" ]]   || { rollback_upgrade "${is_upgrade}" "${backup_bin}" "${backup_service}" "${backup_agent}" "${was_active}" "${orig_dir_owner}"; die "Agent mode setup requires --panel-url when writing agent.json."; }
      [[ -n "${MACHINE_ID}" ]]  || { rollback_upgrade "${is_upgrade}" "${backup_bin}" "${backup_service}" "${backup_agent}" "${was_active}" "${orig_dir_owner}"; die "Agent mode setup requires --machine-id when writing agent.json."; }
      [[ -n "${PANEL_TOKEN}" ]] || { rollback_upgrade "${is_upgrade}" "${backup_bin}" "${backup_service}" "${backup_agent}" "${was_active}" "${orig_dir_owner}"; die "Agent mode setup requires --token when writing agent.json."; }
      # Stage & validate into a temp file BEFORE overwriting any existing working agent.json.
      local staged_agent="${TMP_DIR}/agent.json.new"
      local check_out=""
      write_agent_config_to "${staged_agent}" "${PANEL_URL}" "${MACHINE_ID}" "${PANEL_TOKEN}"
      if ! check_out="$("${BIN_PATH}" check -m agent -c "${staged_agent}" 2>&1)"; then
        [[ -n "${check_out}" ]] && err "${check_out}"
        rollback_upgrade "${is_upgrade}" "${backup_bin}" "${backup_service}" "${backup_agent}" "${was_active}" "${orig_dir_owner}"
        die "Agent configuration check failed; existing ${AGENT_CONFIG_FILE} was left untouched."
      fi
      install -o root -g "${RUN_GROUP}" -m 0640 "${staged_agent}" "${AGENT_CONFIG_FILE}.new"
      mv -f "${AGENT_CONFIG_FILE}.new" "${AGENT_CONFIG_FILE}"
      ok "Validated and wrote agent configuration: ${AGENT_CONFIG_FILE} (snapshot: ${SNAPSHOT_FILE})"
    elif [[ -f "${AGENT_CONFIG_FILE}" ]]; then
      info "Preserving existing agent config: ${AGENT_CONFIG_FILE}"
      # Migrate legacy snapshot_path pointing at root-owned INSTALL_DIR to writable STATE_DIR
      # using literal replacement (safe for any path characters like '.', '&', '|', '\').
      local legacy_snap_esc new_snap_esc
      legacy_snap_esc="$(json_escape "${INSTALL_DIR}/snapshot.json")"
      new_snap_esc="$(json_escape "${SNAPSHOT_FILE}")"
      if grep -Fq "\"${legacy_snap_esc}\"" "${AGENT_CONFIG_FILE}"; then
        replace_literal_in_file "${AGENT_CONFIG_FILE}" "\"${legacy_snap_esc}\"" "\"${new_snap_esc}\""
        chown root:"${RUN_GROUP}" "${AGENT_CONFIG_FILE}"
        chmod 0640 "${AGENT_CONFIG_FILE}"
      fi
      local check_out=""
      if ! check_out="$("${BIN_PATH}" check -m agent -c "${AGENT_CONFIG_FILE}" 2>&1)"; then
        [[ -n "${check_out}" ]] && err "${check_out}"
        rollback_upgrade "${is_upgrade}" "${backup_bin}" "${backup_service}" "${backup_agent}" "${was_active}" "${orig_dir_owner}"
        die "Agent configuration check failed for ${AGENT_CONFIG_FILE}. Fix the config and re-run."
      fi
      ok "Agent configuration validated."
    else
      local staged_agent="${TMP_DIR}/agent.json.new"
      write_agent_config_to \
        "${staged_agent}" \
        "wss://panel.example.com/api/v1/agent/ws" \
        "node-01" \
        "replace-with-machine-secret-token"
      install -o root -g "${RUN_GROUP}" -m 0640 "${staged_agent}" "${AGENT_CONFIG_FILE}.new"
      mv -f "${AGENT_CONFIG_FILE}.new" "${AGENT_CONFIG_FILE}"
      created_placeholder_agent_config=1
      warn "Created template agent config: ${AGENT_CONFIG_FILE}"
      warn "Edit ${AGENT_CONFIG_FILE} with your real panel_url / machine_id / token before starting."
    fi
  else
    if [[ ! -f "${CONFIG_FILE}" ]]; then
      cat > "${CONFIG_FILE}" <<'EOF'
{
  "routing": {
    "connect_timeout_secs": 15,
    "domain_strategy": "ip_if_non_match",
    "rules": [
      { "cidr": "0.0.0.0/8", "action": "reject" },
      { "cidr": "10.0.0.0/8", "action": "reject" },
      { "cidr": "100.64.0.0/10", "action": "reject" },
      { "cidr": "127.0.0.0/8", "action": "reject" },
      { "cidr": "169.254.0.0/16", "action": "reject" },
      { "cidr": "172.16.0.0/12", "action": "reject" },
      { "cidr": "192.168.0.0/16", "action": "reject" },
      { "cidr": "198.18.0.0/15", "action": "reject" },
      { "cidr": "224.0.0.0/4", "action": "reject" },
      { "cidr": "240.0.0.0/4", "action": "reject" },
      { "cidr": "::/128", "action": "reject" },
      { "cidr": "::1/128", "action": "reject" },
      { "cidr": "fc00::/7", "action": "reject" },
      { "cidr": "fe80::/10", "action": "reject" },
      { "cidr": "ff00::/8", "action": "reject" },
      { "port": 25, "action": "reject" }
    ]
  },
  "inbounds": []
}
EOF
      chmod 0640 "${CONFIG_FILE}"
      chown root:"${RUN_GROUP}" "${CONFIG_FILE}"
      created_default_config=1
      ok "Created empty initial config (no exposed nodes): ${CONFIG_FILE}"
    else
      info "Preserving existing config: ${CONFIG_FILE}"
    fi

    # Validate standalone configuration before restarting service; rollback binary if upgrade broke check
    if [[ -f "${CONFIG_FILE}" ]]; then
      local check_out=""
      if ! check_out="$("${BIN_PATH}" check -m standalone -c "${CONFIG_FILE}" 2>&1)"; then
        [[ -n "${check_out}" ]] && err "${check_out}"
        rollback_upgrade "${is_upgrade}" "${backup_bin}" "${backup_service}" "${backup_agent}" "${was_active}" "${orig_dir_owner}"
        die "Configuration check failed for ${CONFIG_FILE}. Fix the config and re-run."
      fi
      ok "Configuration validated."
    fi
  fi

  if has_systemd; then
    write_systemd_unit
    systemctl daemon-reload
    systemctl enable "${SERVICE_NAME}" >/dev/null 2>&1
    if [[ "${NO_START}" -eq 1 ]]; then
      info "Skipping service start (--no-start)."
    elif [[ "${created_placeholder_agent_config}" -eq 1 ]]; then
      info "Skipping service start until ${AGENT_CONFIG_FILE} is configured."
    else
      local restart_ok=1
      if ! systemctl restart "${SERVICE_NAME}"; then
        restart_ok=0
      fi
      sleep 1
      if [[ "${restart_ok}" -eq 1 ]] && systemctl is-active --quiet "${SERVICE_NAME}"; then
        ok "Service '${SERVICE_NAME}' is active and running."
      else
        err "Service '${SERVICE_NAME}' failed to stay active. Recent logs:"
        journalctl -u "${SERVICE_NAME}" -n 30 --no-pager >&2 || true
        rollback_upgrade "${is_upgrade}" "${backup_bin}" "${backup_service}" "${backup_agent}" "${was_active}" "${orig_dir_owner}"
        exit 1
      fi
    fi
    if [[ "${MODE}" == "agent" ]]; then
      # Releases before panel upgrades existed do not know this option.
      "${BIN_PATH}" upgrade --enable-remote --dir "${INSTALL_DIR}" \
        || warn "The panel cannot upgrade this host (needs a newer release)."
    fi
  else
    warn "systemd is not running on this host; skipped unit installation."
    if [[ "${MODE}" == "agent" ]]; then
      info "Run manually with: ${BIN_PATH} run -m agent -c ${AGENT_CONFIG_FILE}"
    else
      info "Run manually with: ${BIN_PATH} run -m standalone -c ${CONFIG_FILE}"
    fi
  fi

  # Remove legacy root-dir snapshot only after upgrade & service restart have fully succeeded.
  if [[ "${migrated_legacy_snapshot}" -eq 1 ]]; then
    rm -f "${INSTALL_DIR}/snapshot.json" "${INSTALL_DIR}/snapshot.json.tmp"
  fi

  ok "Rose installation complete! (mode: ${MODE})"
  if [[ "${MODE}" == "agent" ]]; then
    if [[ "${created_placeholder_agent_config}" -eq 1 ]]; then
      info "Next steps: edit ${AGENT_CONFIG_FILE}, then run: sudo rose check -m agent -c ${AGENT_CONFIG_FILE} && sudo systemctl restart ${SERVICE_NAME}"
    fi
    info "Commands: systemctl status ${SERVICE_NAME} | journalctl -u ${SERVICE_NAME} -f | rose check -m agent -c ${AGENT_CONFIG_FILE} | rose upgrade | rose uninstall"
  else
    if [[ "${created_default_config}" -eq 1 ]]; then
      info "Initial config has an empty 'inbounds' list (no ports opened by default)."
      info "Reference examples: ${INSTALL_DIR}/config.example.json"
      info "Edit config & restart: sudo \${EDITOR:-vi} ${CONFIG_FILE} && sudo rose check -m standalone -c ${CONFIG_FILE} && sudo systemctl restart ${SERVICE_NAME}"
    fi
    info "Commands: systemctl status ${SERVICE_NAME} | journalctl -u ${SERVICE_NAME} -f | rose check -m standalone -c ${CONFIG_FILE} | rose upgrade | rose uninstall"
  fi
}

is_safe_purge_dir() {
  local raw="$1"
  [[ -n "${raw}" && "${raw}" == /* ]] || return 1
  local resolved="${raw}"
  if need_cmd realpath; then
    resolved="$(realpath -m "${raw}" 2>/dev/null || echo "${raw}")"
  elif need_cmd readlink; then
    resolved="$(readlink -f "${raw}" 2>/dev/null || echo "${raw}")"
  fi
  resolved="${resolved%/}"
  case "${resolved}" in
    ""|"/"|"/bin"|"/boot"|"/dev"|"/etc"|"/home"|"/lib"|"/lib64"|"/opt"|"/proc"|"/root"|"/run"|"/sbin"|"/srv"|"/sys"|"/tmp"|"/usr"|"/usr/bin"|"/usr/local"|"/usr/local/bin"|"/var"|"/var/lib")
      return 1
      ;;
    /home/*)
      local rest="${resolved#/home/}"
      [[ "${rest}" == */* ]] || return 1
      ;;
  esac
  return 0
}

do_uninstall() {
  require_root
  info "Uninstalling Rose..."

  if has_systemd; then
    if systemctl list-unit-files "${SERVICE_NAME}.service" >/dev/null 2>&1; then
      systemctl stop "${SERVICE_NAME}" >/dev/null 2>&1 || true
      systemctl disable "${SERVICE_NAME}" >/dev/null 2>&1 || true
    fi
  fi

  if [[ -f "${SERVICE_FILE}" ]]; then
    rm -f "${SERVICE_FILE}"
    ok "Removed ${SERVICE_FILE}"
  fi

  local unit
  for unit in rose-upgrade.path rose-upgrade.service; do
    if [[ -f "/etc/systemd/system/${unit}" ]]; then
      if has_systemd; then
        systemctl disable --now "${unit}" >/dev/null 2>&1 || true
      fi
      rm -f "/etc/systemd/system/${unit}"
      ok "Removed /etc/systemd/system/${unit}"
    fi
  done
  rm -f "${INSTALL_DIR}/upgrade.outcome" "${STATE_DIR}/upgrade.request"

  if has_systemd; then
    systemctl daemon-reload 2>/dev/null || true
    systemctl reset-failed "${SERVICE_NAME}" 2>/dev/null || true
  fi

  if [[ -L "${SYMLINK_PATH}" ]]; then
    rm -f "${SYMLINK_PATH}"
    ok "Removed symlink ${SYMLINK_PATH}"
  fi

  if [[ -f "${BIN_PATH}" ]]; then
    rm -f "${BIN_PATH}"
    ok "Removed ${BIN_PATH}"
  else
    info "Binary ${BIN_PATH} not found (already removed)."
  fi

  if [[ "${PURGE}" -eq 1 ]]; then
    if [[ -d "${INSTALL_DIR}" ]]; then
      if is_safe_purge_dir "${INSTALL_DIR}"; then
        rm -rf "${INSTALL_DIR}"
        ok "Purged directory: ${INSTALL_DIR}"
      else
        die "Refusing to --purge unsafe or system directory: ${INSTALL_DIR}"
      fi
    fi
  else
    if [[ -f "${CONFIG_FILE}" || -f "${AGENT_CONFIG_FILE}" || -f "${SNAPSHOT_FILE}" ]]; then
      info "Preserved configuration/snapshot files under ${INSTALL_DIR} (pass --purge to remove everything)."
    elif [[ -d "${INSTALL_DIR}" ]]; then
      rmdir "${INSTALL_DIR}" 2>/dev/null || true
    fi
  fi

  ok "Rose uninstalled."
}

do_check() {
  [[ -x "${BIN_PATH}" ]] || die "Binary not found at ${BIN_PATH}."
  local check_mode="${MODE}"
  if [[ -z "${check_mode}" ]]; then
    if [[ -f "${SERVICE_FILE}" ]] && grep -Eq 'ExecStart=.*rose[[:space:]]+run[[:space:]]+(-m|--mode)(=|[[:space:]]+)agent([[:space:]]|$)' "${SERVICE_FILE}"; then
      check_mode="agent"
    elif [[ -f "${CONFIG_FILE}" ]]; then
      check_mode="standalone"
    elif [[ -f "${AGENT_CONFIG_FILE}" ]]; then
      check_mode="agent"
    else
      die "No config.json or agent.json found in ${INSTALL_DIR}."
    fi
  fi

  if [[ "${check_mode}" == "agent" ]]; then
    "${BIN_PATH}" check -m agent -c "${AGENT_CONFIG_FILE}"
  else
    "${BIN_PATH}" check -m standalone -c "${CONFIG_FILE}"
  fi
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
