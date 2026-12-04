#!/usr/bin/env bash
# After a deploy: the mail provider still takes the service's key.
set -euo pipefail
timeout="${SMOKE_TIMEOUT:-10}"
curl -fsS --max-time "$timeout" -H "Authorization: Bearer $RESEND_API_KEY" https://api.resend.com/domains
echo "release $RELEASE checked"
