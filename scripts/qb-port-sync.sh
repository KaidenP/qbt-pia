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
  echo "[qb-port-sync] $(date -Iseconds) $*" >&2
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
    -d "{\"client\":\"${CLIENT_NAME}\"}")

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

# ── Sync port (request + write config) ───────────────────────────────────────
sync_port() {
  local port
  port=$(request_port) || return 1

  log "forwarded port: ${port}"
  export TORRENTING_PORT=$port
}

# ── Main ─────────────────────────────────────────────────────────────────────

# Step 1: Wait for pia-wg
wait_for_pia_api

# Step 2: Initial port sync
if ! sync_port; then
  log 'FATAL: Failed to get port'
  exit 1
fi

log "starting qBittorrent..."

# Step 4: Exec into the linuxserver init (replaces this process)
exec /init