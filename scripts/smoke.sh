#!/usr/bin/env sh
set -eu
base="${BASE_URL:-http://127.0.0.1:8080}"
curl -fsS "$base/healthz" >/dev/null
curl -fsS -X POST "$base/api/v1/registration/options" -H 'content-type: application/json' -d '{"tenant_id":"demo","user_id":"smoke","rp_id":"login.example.test"}' >/dev/null
echo "smoke ok"
