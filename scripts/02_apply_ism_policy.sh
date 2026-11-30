#!/usr/bin/env bash
# =============================================================================
# Applies the 3-day Index State Management (ISM) retention policy to Wazuh Indexer
# Run from WSL2 / Git Bash after the Docker stack is healthy.
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
POLICY_FILE="${REPO_ROOT}/config/indexer/ism_3day_retention.json"
POLICY_ID="wazuh-3day-retention"

# Load .env if present
if [[ -f "${REPO_ROOT}/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "${REPO_ROOT}/.env"
  set +a
fi

INDEXER_HOST="${INDEXER_HOST:-https://localhost:${WAZUH_INDEXER_PORT:-9200}}"
INDEXER_USER="${INDEXER_USERNAME:-admin}"
INDEXER_PASS="${INDEXER_PASSWORD:-SecretPassword}"

if [[ ! -f "${POLICY_FILE}" ]]; then
  echo "[ERROR] Policy file not found: ${POLICY_FILE}" >&2
  exit 1
fi

echo "Applying ISM policy '${POLICY_ID}' to ${INDEXER_HOST}..."

HTTP_CODE=$(curl -sk -o /tmp/ism_response.json -w "%{http_code}"   -u "${INDEXER_USER}:${INDEXER_PASS}"   -X PUT "${INDEXER_HOST}/_plugins/_ism/policies/${POLICY_ID}"   -H "Content-Type: application/json"   --data-binary @"${POLICY_FILE}")

if [[ "${HTTP_CODE}" == "200" || "${HTTP_CODE}" == "201" ]]; then
  echo "[OK] Policy '${POLICY_ID}' created/applied (HTTP ${HTTP_CODE})."
elif [[ "${HTTP_CODE}" == "409" ]]; then
  echo "[INFO] Policy '${POLICY_ID}' already exists (HTTP 409). Fetching current policy..."
  curl -sk -u "${INDEXER_USER}:${INDEXER_PASS}"     "${INDEXER_HOST}/_plugins/_ism/policies/${POLICY_ID}"
  echo ""
else
  echo "[ERROR] Failed to apply ISM policy (HTTP ${HTTP_CODE}):" >&2
  cat /tmp/ism_response.json >&2
  echo "" >&2
  exit 1
fi

echo "Verifying active ISM policy..."
curl -sk -u "${INDEXER_USER}:${INDEXER_PASS}"   "${INDEXER_HOST}/_plugins/_ism/policies/${POLICY_ID}" | head -c 500
echo ""
echo "[DONE] 3-day retention policy is active for wazuh-alerts-*."
