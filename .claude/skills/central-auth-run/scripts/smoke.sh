#!/usr/bin/env bash
# Builds and runs the service with a throwaway database, signs in and opens
# the dashboard. Usage, from anywhere: bash .../smoke.sh [BINARY]
set -euo pipefail
bin=${1:+$(realpath "$1")}
cd "$(dirname "$0")/../../../.."

work=$(mktemp -d)
pid=
finish() {
  status=$?
  if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  if [ $status -ne 0 ]; then echo "smoke test FAILED" >&2; cat "$work/log" >&2 2>/dev/null || true; fi
  rm -rf "$work"
}
trap finish EXIT

if [ -z "$bin" ]; then
  CGO_ENABLED=0 go build -o "$work/" ./cmd/central-auth
  bin=$work/central-auth
fi
cd "$work" # the config uses a relative database path
cat > config.json <<'JSON'
{ "auth_host": "auth.localhost:9100", "database": "smoke.db", "dev_http": true,
  "public_listen": "127.0.0.1:9100", "verify_listen": "127.0.0.1:9101",
  "apps": [{ "key": "demo", "host": "demo.localhost:9100", "upstream": "http://127.0.0.1:8765" }] }
JSON

temp=$("$bin" -config config.json admin create smoke | sed -n 's/^Temporary password: //p')
"$bin" -config config.json serve > log 2>&1 &
pid=$!

base=http://auth.localhost:9100
req() { curl -sS -m 10 --noproxy '*' --resolve auth.localhost:9100:127.0.0.1 -b jar -c jar -H "Origin: $base" -o body -w '%{http_code} %{redirect_url}' "$@"; }
expect() { # description, expected result, curl arguments
  local name=$1 want=$2 got; shift 2
  got=$(req "$@")
  if [ "${got% }" != "$want" ]; then echo "$name: got '$got', want '$want'" >&2; exit 1; fi
  echo "ok  $name"
}

for _ in $(seq 50); do
  kill -0 "$pid" 2>/dev/null || { echo "the service stopped at startup" >&2; exit 1; }
  curl -s -m 1 --noproxy '*' -o /dev/null http://127.0.0.1:9100/ && break
  sleep 0.1
done

new="smoke test tractor lemon"
expect "login page"             "200" "$base/login"
expect "wrong password refused" "401" -d username=smoke -d password=wrong "$base/login"
expect "sign in"                "303 $base/account" -d username=smoke --data-urlencode "password=$temp" "$base/login"
expect "change password"        "303 $base/account?ok=1" --data-urlencode "current=$temp" --data-urlencode "new=$new" --data-urlencode "confirm=$new" "$base/account"
expect "dashboard"              "200" "$base/admin"
expect "create user"            "200" -d username=someone "$base/admin/users"
expect "sign out"               "303 $base/login?out=1" -X POST "$base/logout"
expect "dashboard closed"       "303 $base/login" "$base/admin"
cat > app.json <<'JSON'
{ "key": "added", "host": "added.localhost:9100", "upstream": "8766", "rules": [{ "path": "/open", "public": true }] }
JSON
expect "unknown app"            "403" -H "X-Auth-App: added" http://127.0.0.1:9101/verify
if "$bin" -config config.json app apply app.json > out 2>&1; then echo "a public path was added without consent" >&2; exit 1; fi
"$bin" -config config.json app apply app.json --allow-public > out
expect "app added by a command" "401" -H "X-Auth-App: added" http://127.0.0.1:9101/verify
expect "session check"          "401" -H "X-Auth-App: demo" http://127.0.0.1:9101/verify
echo "smoke test passed"
