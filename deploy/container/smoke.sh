#!/bin/sh
# Starts the image and checks that it serves, stops and refuses a bad setup.
#   deploy/container/smoke.sh [image]
set -eu

image="${1:-valet}"
name="valet-smoke-$$"
port="${SMOKE_PORT:-18080}"
issuer="http://localhost:$port"
work="$(mktemp -d)"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; docker volume rm "$name" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

fail() {
  echo "FAIL: $1" >&2
  docker logs "$name" 2>&1 | tail -20 >&2 || true
  exit 1
}

docker run --rm "$image" keys > "$work/valet.env"
grep -q '^VALET_SIGNING_KEY=' "$work/valet.env" || fail "the keys command printed no signing key"

cat > "$work/valet.config.json" <<JSON
{ "name": "Smoke test", "upstream": { "url": "https://api.acme.test/v1" }, "scopes": [{ "name": "api.read", "description": "View" }] }
JSON
# The image does not run as root, so the file has to be readable by anyone.
chmod 755 "$work" && chmod 644 "$work/valet.config.json"

start() {
  docker run -d --name "$name" --env-file "$work/valet.env" -e VALET_ISSUER="$issuer" \
    -v "$work/valet.config.json:/config/valet.config.json:ro" -v "$name:/data" -p "$port:8080" "$image" >/dev/null
  i=0
  until curl -fsS "$issuer/healthz" >/dev/null 2>&1; do
    i=$((i + 1))
    [ "$i" -lt 30 ] || fail "the server did not answer its health check within 30 seconds"
    sleep 1
  done
}

start
[ "$(curl -fsS "$issuer/healthz")" = "ok" ] || fail "the health check did not say ok"
curl -fsS "$issuer/.well-known/oauth-authorization-server" | grep -q "\"issuer\":\"$issuer\"" || fail "the metadata does not name the issuer"
curl -fsS "$issuer/.well-known/jwks.json" | grep -q '"kty":"RSA"' || fail "no signing key is published"
[ "$(docker exec "$name" id -u)" != "0" ] || fail "the server runs as root"
[ "$(docker exec "$name" stat -c %a /data/valet.db)" = "600" ] || fail "the database can be read by others"

docker stop "$name" >/dev/null
[ "$(docker inspect -f '{{.State.ExitCode}}' "$name")" = "0" ] || fail "the server did not stop cleanly"
docker rm "$name" >/dev/null

# The volume outlives the container, and a second one opens the same database.
start
docker rm -f "$name" >/dev/null

if docker run --rm -e VALET_ISSUER="$issuer" "$image" 2> "$work/refused"; then
  fail "the server started with no configuration"
fi
grep -q "VALET_CONFIG" "$work/refused" || fail "a missing config file was not named: $(cat "$work/refused")"

echo "The image works."
