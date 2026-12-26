#!/bin/bash
# Tell the dashboard where the GitHub run is: flow.sh SCAN_ID STEP running|done|failed [DETAIL]
set -euo pipefail
node "$(dirname "$0")/gate.js" event --scan-id "$1" --stage flow.step \
  --data "$(node -p 'JSON.stringify({ step: process.argv[1], status: process.argv[2], detail: process.argv[3] })' "$2" "$3" "${4:-}")"
