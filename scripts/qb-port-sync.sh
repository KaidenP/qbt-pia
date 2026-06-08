#!/usr/bin/env bash
set -e

# qb-port-sync.sh — Entrypoint for the qBittorrent container.
#
# Before launching qBittorrent, this script:
#   1. Waits for the pia-wg HTTP API to be ready
#   2. Requests a forwarded port from pia-wg
#   3. Writes the port into qBittorrent's config file
#   4. Starts a background loop that renews the port binding every 15 min
#   5. exec's into /init (the linuxserver s6 init) to run qBittorrent

PIA_API_URL="${PIA_API_URL:-http://127.0.0.1:8080}"
CLIENT_NAME="${CLIENT_NAME:-qbittorrent}"
CONFIG_FILE="${CONFIG_FILE:-/config/qBittorrent/config/qBittorrent.conf}"
SYNC_INTERVAL="${SYNC_INTERVAL:-900}"  # 15 minutes

log() {
  echo "[qb-port-sync] $(date -Iseconds) $*"
}

# ── Wait for pia-wg API ──────────────────────────────────────────────────────
wait_for_pia_api() {
  local max_attempts=30
  local attempt=0

  log "waiting for pia-wg API at ${PIA_API_URL}..."
  while [ $attempt -lt "$max_attempts" ]; do
    if curl -sf "${PIA_API_URL}/health" 2>/dev/null | grep -q '"status":"healthy"'; then
      log "pia-wg API is ready"
      return 0
    fi
    attempt=$((attempt + 1))
    sleep 2
  done

  log "ERROR: pia-wg API did not become ready after ${max_attempts} attempts"
  return 1
}

# ── Request a port from pia-wg ───────────────────────────────────────────────
request_port() {
  log "requesting forwarded port from pia-wg..."

  local response
  response=$(curl -s -X POST \
    "${PIA_API_URL}/ports/request" \
    -d "client=${CLIENT_NAME}")

  if [ $? -ne 0 ] || [ -z "$response" ]; then
    log "ERROR: failed to request port from pia-wg"
    return 1
  fi

  local port
  port=$(echo "$response" | sed -n 's/.*"port":\([0-9]*\).*/\1/p')

  if [ -z "$port" ] || [ "$port" = "0" ]; then
    log "ERROR: invalid port returned: $response"
    return 1
  fi

  echo "$port"
}

# ── Update qBittorrent config with the given port ────────────────────────────
set_qbittorrent_port() {
  local port="$1"

  # Ensure config directory exists
  local config_dir
  config_dir=$(dirname "$CONFIG_FILE")
  mkdir -p "$config_dir"

  # Create config file with defaults if it doesn't exist
  if [ ! -f "$CONFIG_FILE" ]; then
    cat > "$CONFIG_FILE" <<-EOF
[LegalNotice]
Accepted=true

[Preferences]
Connection\\PortRangeMin=${port}
Connection\\PortRangeMax=${port}
Connection\\UPnP=false
Downloads\\UseIncomingPort=${port}
EOF
    log "created new config with port ${port}"
    return 0
  fi

  # Update the port in existing config
  # First handle Connection\PortRangeMin/Max and Downloads\UseIncomingPort
  local tmp_file
  tmp_file="$(mktemp)"

  if grep -q 'Connection\\PortRangeMin' "$CONFIG_FILE"; then
    sed "s/Connection\\\\PortRangeMin=[0-9]*/Connection\\\\PortRangeMin=${port}/" "$CONFIG_FILE" \
      | sed "s/Connection\\\\PortRangeMax=[0-9]*/Connection\\\\PortRangeMax=${port}/" \
      | sed "s/Downloads\\\\UseIncomingPort=[0-9]*/Downloads\\\\UseIncomingPort=${port}/" \
      > "$tmp_file"
  elif grep -q '^\[Preferences\]' "$CONFIG_FILE"; then
    # Add port settings after [Preferences]
    sed "/^\[Preferences\]/a\
Connection\\\\PortRangeMin=${port}\nConnection\\\\PortRangeMax=${port}\nDownloads\\\\UseIncomingPort=${port}" \
      "$CONFIG_FILE" > "$tmp_file"
  else
    # No [Preferences] section, append everything
    cat "$CONFIG_FILE" > "$tmp_file"
    cat >> "$tmp_file" <<-EOF

[Preferences]
Connection\\PortRangeMin=${port}
Connection\\PortRangeMax=${port}
Downloads\\UseIncomingPort=${port}
EOF
  fi

  mv "$tmp_file" "$CONFIG_FILE"
  log "updated config with port ${port}"
}

# ── Sync port (request + write config) ───────────────────────────────────────
sync_port() {
  local port
  port=$(request_port) || return 1

  log "forwarded port: ${port}"
  set_qbittorrent_port "$port"
}

# ── Main ─────────────────────────────────────────────────────────────────────

# Step 1: Wait for pia-wg
wait_for_pia_api

# Step 2: Initial port sync
sync_port || log "WARNING: initial port sync failed, will retry in background"

# Step 3: Start background sync loop (keeps the port lease alive in pia-wg
#         and re-applies it to qBittorrent's config in case it was overwritten)
sync_loop() {
  while true; do
    sleep "$SYNC_INTERVAL"
    sync_port || log "WARNING: background port sync failed"
  done
}

sync_loop &

log "starting qBittorrent..."

# Step 4: Exec into the linuxserver init (replaces this process)
exec /init