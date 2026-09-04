#!/usr/bin/env bash
set -euo pipefail

# Triggers the downstream deployment repository after a successful build.
TOKEN="__GITHUB_OAUTH__"

curl -sS -X POST \
  -H "Authorization: token ${TOKEN}" \
  -H "Accept: application/vnd.github+json" \
  https://api.github.com/repos/acme/infra/dispatches \
  -d '{"event_type":"deploy"}'
