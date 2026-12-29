#!/usr/bin/env bash
# Deploy and launch the native aarch64-linux-android `lanx` daemon on an Android device
# over Wireless ADB or USB ADB (uid 2000 shell, zero root, native /dev/uhid KVM).
set -euo pipefail

SERIAL=""
BINARY=""
CLUSTER_KEY=""
LOCAL_CONFIG=""
CONFIG_FILE=""
DEVICE_NAME=""
RECEIVE_DIR="/sdcard/Download/Lanx"
REMOTE_DIR="/data/local/tmp"
LOW_LATENCY_WIFI=0
BACKGROUND=0
SHIZUKU_ONLY=0
STATIC_PEERS=()

usage() {
  cat <<'EOF'
Usage: scripts/deploy-android.sh [options]

Options:
  -s, --serial <ip:port|serial>  ADB device serial or wireless host:port (auto-connects if host:port)
  -b, --binary <path>            Path to compiled aarch64-linux-android lanx ELF binary
  -k, --cluster-key <key>        Shared LAN cluster_key (auto-read from local config if omitted)
  -l, --local-config <path>      Local desktop config.toml to read cluster_key from
  -c, --config-file <path>       Custom Android lanx.toml to push verbatim
  -n, --device-name <name>       Friendly device_name on Android (defaults to sanitized ro.product.model)
  -d, --receive-dir <path>       Android receive directory (default: /sdcard/Download/Lanx)
      --remote-dir <path>        Remote staging directory on Android (default: /data/local/tmp)
      --static-peer <ip:port>    Optional static peer fallback (repeatable)
      --low-latency-wifi         Enable Android Wi-Fi low-latency mode (best-effort)
      --background               Launch daemon detached via nohup (logs to /data/local/tmp/lanx.log)
      --shizuku-only             Push binary + config and print rish command without starting via ADB
  -h, --help                     Show this help message

Examples:
  ./scripts/deploy-android.sh --serial 192.168.1.55:5555 --low-latency-wifi
  ./scripts/deploy-android.sh --serial 192.168.1.55:5555 --cluster-key "lanx_k1_..." --background
  ./scripts/deploy-android.sh --shizuku-only
EOF
}

info() { printf '\033[36m[lanx-android]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[lanx-android] WARN:\033[0m %s\n' "$*" >&2; }
fail() { printf '\033[31m[lanx-android] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    -s|--serial)           SERIAL="${2:?missing value for $1}"; shift 2 ;;
    -b|--binary)           BINARY="${2:?missing value for $1}"; shift 2 ;;
    -k|--cluster-key)      CLUSTER_KEY="${2:?missing value for $1}"; shift 2 ;;
    -l|--local-config)     LOCAL_CONFIG="${2:?missing value for $1}"; shift 2 ;;
    -c|--config-file)      CONFIG_FILE="${2:?missing value for $1}"; shift 2 ;;
    -n|--device-name)      DEVICE_NAME="${2:?missing value for $1}"; shift 2 ;;
    -d|--receive-dir)      RECEIVE_DIR="${2:?missing value for $1}"; shift 2 ;;
    --remote-dir)          REMOTE_DIR="${2:?missing value for $1}"; shift 2 ;;
    --static-peer)         STATIC_PEERS+=("${2:?missing value for $1}"); shift 2 ;;
    --low-latency-wifi)    LOW_LATENCY_WIFI=1; shift ;;
    --background)          BACKGROUND=1; shift ;;
    --shizuku-only)        SHIZUKU_ONLY=1; shift ;;
    -h|--help)             usage; exit 0 ;;
    *)                     fail "Unknown option: $1 (use --help)" ;;
  esac
done

adb_cmd() {
  if [[ -n "$SERIAL" ]]; then
    adb -s "$SERIAL" "$@"
  else
    adb "$@"
  fi
}

extract_cluster_key() {
  local path="$1"
  [[ -f "$path" ]] || return 1
  local val
  val="$(sed -nE 's/^[[:space:]]*cluster_key[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' "$path" | head -n 1)"
  if [[ -n "$val" && "$val" != "lanx_k1_CHANGE_ME_GENERATED_BY_LANX_INIT" ]]; then
    printf '%s' "$val"
    return 0
  fi
  return 1
}

toml_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  printf '%s' "$s"
}

# 1. Verify adb is installed
command -v adb >/dev/null 2>&1 || fail "adb not found in PATH. Install Android Platform-Tools."

# 2. Locate compiled aarch64-linux-android binary
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"

if [[ -z "$BINARY" ]]; then
  for cand in \
    "$REPO_ROOT/target/aarch64-linux-android/release/lanx" \
    "$REPO_ROOT/target/aarch64-linux-android/debug/lanx"; do
    if [[ -f "$cand" ]]; then
      BINARY="$cand"
      break
    fi
  done
fi

if [[ -z "$BINARY" || ! -f "$BINARY" ]]; then
  fail "Could not find compiled aarch64-linux-android 'lanx' binary.
Build it first from $REPO_ROOT with cargo-zigbuild or cargo-ndk:
  rustup target add aarch64-linux-android
  cargo zigbuild --release --target aarch64-linux-android -p lanx
  # or: cargo ndk -t arm64-v8a build --release -p lanx
Then re-run this script (or pass --binary <path>)."
fi

# Verify ELF magic (\x7fELF)
ELF_MAGIC="$(od -An -tx1 -N4 "$BINARY" | tr -d ' \n')"
if [[ "$ELF_MAGIC" != "7f454c46" ]]; then
  fail "Binary '$BINARY' is not an ELF executable (magic=$ELF_MAGIC). Pass an aarch64-linux-android build."
fi
info "Using Android binary: $BINARY"

# 3. Connect wireless ADB if --serial looks like host:port
if [[ -n "$SERIAL" && "$SERIAL" == *:* ]]; then
  if ! adb devices | grep -Fq "${SERIAL}"$'\t'"device"; then
    info "Connecting wireless ADB to $SERIAL ..."
    adb connect "$SERIAL" || true
  fi
fi

STATE="$(adb_cmd get-state 2>/dev/null || true)"
if [[ "$STATE" != "device" ]]; then
  adb devices -l >&2 || true
  fail "No ready ADB device (state='$STATE'). Pass --serial <ip:port> for Wireless ADB."
fi

# 4. Inspect target Android device
MODEL="$(adb_cmd shell getprop ro.product.model 2>/dev/null | tr -d '\r' || true)"
RELEASE="$(adb_cmd shell getprop ro.build.version.release 2>/dev/null | tr -d '\r' || true)"
ABI="$(adb_cmd shell getprop ro.product.cpu.abi 2>/dev/null | tr -d '\r' || true)"
SHELL_ID="$(adb_cmd shell id 2>/dev/null | tr -d '\r' || true)"
UHID_LS="$(adb_cmd shell 'ls -l /dev/uhid 2>&1' 2>/dev/null | tr -d '\r' || true)"

info "Target device: ${MODEL:-unknown} (Android ${RELEASE:-unknown}, ABI: ${ABI:-unknown})"
info "Shell identity: $SHELL_ID"
info "/dev/uhid status: $UHID_LS"
if [[ -n "$ABI" && "$ABI" != *arm64* ]]; then
  warn "Device ABI is '$ABI' (expected arm64-v8a for aarch64-linux-android binary)."
fi

# 5. Prepare lanx.toml
REMOTE_BIN="${REMOTE_DIR}/lanx"
REMOTE_CFG="${REMOTE_DIR}/lanx.toml"
TEMP_CFG=""
cleanup() {
  if [[ -n "$TEMP_CFG" && -f "$TEMP_CFG" ]]; then
    rm -f "$TEMP_CFG"
  fi
}
trap cleanup EXIT

if [[ -z "$CONFIG_FILE" ]]; then
  if [[ -z "$CLUSTER_KEY" ]]; then
    SEARCH_PATHS=()
    [[ -n "$LOCAL_CONFIG" ]] && SEARCH_PATHS+=("$LOCAL_CONFIG")
    SEARCH_PATHS+=(
      "./lanx.toml"
      "$REPO_ROOT/lanx.toml"
      "$HOME/Library/Application Support/lanx/config.toml"
      "${XDG_CONFIG_HOME:-$HOME/.config}/lanx/config.toml"
    )
    for p in "${SEARCH_PATHS[@]}"; do
      if key="$(extract_cluster_key "$p")"; then
        CLUSTER_KEY="$key"
        info "Loaded cluster_key from $p"
        break
      fi
    done
  fi
  if [[ -z "$CLUSTER_KEY" && -n "${LANX_CLUSTER_KEY:-}" ]]; then
    CLUSTER_KEY="$LANX_CLUSTER_KEY"
    info "Loaded cluster_key from \$LANX_CLUSTER_KEY"
  fi
  if [[ -z "$CLUSTER_KEY" ]]; then
    fail "No cluster_key found. Run 'lanx init' on your desktop first, or pass --cluster-key <key> / --local-config <path> / --config-file <path>."
  fi

  if [[ -z "$DEVICE_NAME" ]]; then
    if [[ -n "$MODEL" ]]; then
      DEVICE_NAME="$(printf '%s' "$MODEL" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9]+/-/g; s/^-+//; s/-+$//')"
    fi
    [[ -n "$DEVICE_NAME" ]] || DEVICE_NAME="android-device"
  fi

  PEERS_TOML="[]"
  if [[ ${#STATIC_PEERS[@]} -gt 0 ]]; then
    PEERS_TOML="["
    for i in "${!STATIC_PEERS[@]}"; do
      [[ "$i" -gt 0 ]] && PEERS_TOML+=", "
      PEERS_TOML+="\"$(toml_escape "${STATIC_PEERS[$i]}")\""
    done
    PEERS_TOML+="]"
  fi

  TEMP_CFG="$(mktemp)"
  cat >"$TEMP_CFG" <<EOF
# Auto-generated by scripts/deploy-android.sh for Android (uid 2000 Shizuku / Wireless ADB)

[node]
device_name = "$(toml_escape "$DEVICE_NAME")"
identity_file = "$(toml_escape "$REMOTE_DIR")/identity.key"

[security]
cluster_key = "$(toml_escape "$CLUSTER_KEY")"
agent_exec_enabled = false
local_api_require_token = false

[network]
listen_port = 52690
local_api_addr = "127.0.0.1:52691"
static_peers = $PEERS_TOML
allow_interfaces = []
deny_interfaces = []
allow_overlay_subnets = false

[transfer]
download_dir = "$(toml_escape "$RECEIVE_DIR")"
conflict_policy = "rename"
chunk_size_bytes = 262144
max_concurrent_transfers = 4

[clipboard]
auto_sync = true
sync_images = true
max_bytes = 33554432

[kvm]
enabled = true
panic_hotkey = "Ctrl+Alt+Shift+Escape"
edge_dwell_ms = 35
corner_deadzone_px = 32
udp_fastpath = true
telemetry_redact_text_keys = true
EOF
  CONFIG_FILE="$TEMP_CFG"
else
  [[ -f "$CONFIG_FILE" ]] || fail "Specified --config-file '$CONFIG_FILE' does not exist."
  info "Using custom Android config: $CONFIG_FILE"
fi

# 6. Push binary & config, chmod +x, ensure receive dir exists
info "Pushing binary to $REMOTE_BIN ..."
adb_cmd push "$BINARY" "$REMOTE_BIN"
adb_cmd shell "chmod 755 '$REMOTE_BIN'"

info "Pushing config to $REMOTE_CFG ..."
adb_cmd push "$CONFIG_FILE" "$REMOTE_CFG"
adb_cmd shell "chmod 600 '$REMOTE_CFG'"

info "Ensuring receive directory exists: $RECEIVE_DIR"
adb_cmd shell "mkdir -p '$RECEIVE_DIR'"

# 7. Optional Wi-Fi low-latency mode
if [[ "$LOW_LATENCY_WIFI" -eq 1 ]]; then
  info "Enabling Android Wi-Fi low-latency mode (best-effort)..."
  WIFI_OUT="$(adb_cmd shell 'cmd wifi force-low-latency-mode enabled 2>&1' 2>/dev/null | tr -d '\r' || true)"
  [[ -n "$WIFI_OUT" ]] && info "Wi-Fi low-latency response: $WIFI_OUT"
fi

# 8. Print standalone Shizuku (rish) command
printf '\n\033[32m=== Shizuku (rish) Standalone Launch Command ===\033[0m\n'
printf '  rish -c "%s up --config %s"\n' "$REMOTE_BIN" "$REMOTE_CFG"
printf '  (Background via Shizuku: rish -c "nohup %s up --config %s > %s/lanx.log 2>&1 &")\n' "$REMOTE_BIN" "$REMOTE_CFG" "$REMOTE_DIR"
printf '\033[32m================================================\033[0m\n\n'

if [[ "$SHIZUKU_ONLY" -eq 1 ]]; then
  info "Deployment complete (--shizuku-only set; skipped ADB daemon launch)."
  exit 0
fi

# 9. Stop any stale instance and launch `lanx up`
adb_cmd shell "pkill -f '$REMOTE_BIN up' >/dev/null 2>&1 || true" >/dev/null 2>&1 || true

if [[ "$BACKGROUND" -eq 1 ]]; then
  info "Starting lanx daemon in background on Android (log: $REMOTE_DIR/lanx.log)..."
  adb_cmd shell "nohup '$REMOTE_BIN' up --config '$REMOTE_CFG' > '$REMOTE_DIR/lanx.log' 2>&1 < /dev/null &"
  sleep 1
  info "Daemon started. Recent log output:"
  adb_cmd shell "tail -n 20 '$REMOTE_DIR/lanx.log' 2>&1" || true
else
  info "Launching lanx daemon in foreground (press Ctrl+C to stop)..."
  exec adb_cmd shell "'$REMOTE_BIN' up --config '$REMOTE_CFG'"
fi
