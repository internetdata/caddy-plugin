#!/bin/bash
# The module in Caddy's own images, built with xcaddy as the README's Dockerfile builds it, by the API and from the MMDB files
# in testdata/: bash scripts/e2e.sh [<caddy version>]
set -euo pipefail

version="${1:-2.11.9}"
here="$(cd "$(dirname "$0")/.." && pwd)"
name="internetdata-caddy-$$"
work="$(mktemp -d)"
trap 'docker rm -f "$name" "$name-api" > /dev/null 2>&1 || true; docker network rm "$name" > /dev/null 2>&1 || true
    docker rmi "$name" > /dev/null 2>&1 || true; rm -rf "$work"' EXIT

cat > "$work/Dockerfile" <<DOCKER
FROM caddy:${version}-builder AS builder
COPY . /module
RUN GOMAXPROCS=\${JOBS:-4} xcaddy build v${version} --with github.com/internetdata/caddy-plugin=/module

FROM caddy:${version}
COPY --from=builder /usr/bin/caddy /usr/bin/caddy
DOCKER
docker build -q -t "$name" -f "$work/Dockerfile" "$here" > /dev/null
docker network create "$name" > /dev/null
subnet="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$name")"

# The InternetData API, answered by Caddy itself.
cat > "$work/api" <<'CADDY'
:9001 {
	@known {
		path /185.65.134.1
		header Authorization "Bearer test-key"
		header User-Agent internetdata-caddy/*
	}
	header Content-Type application/json
	respond @known `{"ip":"185.65.134.1","is_vpn":true,"is_tor":false,"is_relay":false,"location":{"country":"NL"},"asn":{"asn":39351,"name":"31173 Services AB"}}`
	respond 500
}
:9002 {
	respond "country={header.X-InternetData-Country} vpn={header.X-InternetData-VPN} tor={header.X-InternetData-Tor} error={header.X-InternetData-Error} matched={header.X-InternetData-Matched}"
}
CADDY
cat > "$work/Caddyfile" <<CADDY
{
	servers {
		trusted_proxies static ${subnet}
		trusted_proxies_strict
	}
}
:8001 {
	internetdata {
		api_key {env.TEST_KEY}
		base_url http://api:9001
	}
	reverse_proxy api:9002
}
:8002 {
	internetdata {
		api_key {env.TEST_KEY}
		base_url http://api:9001
		block vpn
	}
	reverse_proxy api:9002
}
:8003 {
	internetdata {
		databases /databases
		block tor
		action log
	}
	reverse_proxy api:9002
}
CADDY
docker run --rm -d --name "$name-api" --network "$name" --network-alias api -v "$work/api:/etc/caddy/Caddyfile:ro" "caddy:${version}" > /dev/null
docker run --rm -d --name "$name" --network "$name" -e TEST_KEY=test-key -v "$work/Caddyfile:/etc/caddy/Caddyfile:ro" \
    -v "$here/testdata:/databases:ro" "$name" > /dev/null

visit() {
    docker exec "$name-api" wget -qO- --header "X-Forwarded-For: $2" --header "X-InternetData-Country: US" "http://${name}:$1/" 2>&1 || true
}
want() {
    [[ "$2" == *"$3"* ]] || { echo "$1: got '$2', want '$3'" >&2; docker logs "$name" 2>&1 | tail -20 >&2; exit 1; }
}
for _ in $(seq 40) ; do
    [[ "$(visit 8001 10.0.0.1)" == country=* ]] && break
    sleep 0.25
done
want "by the API" "$(visit 8001 185.65.134.1)" "country=NL vpn=1 tor=0 error= matched="
want "a lookup that fails" "$(visit 8001 45.33.32.1)" "country= vpn= tor= error=server_error matched="
want "a private address" "$(visit 8001 10.9.8.7)" "country= vpn= tor= error= matched="
want "a VPN, refused" "$(visit 8002 185.65.134.1)" "403 Forbidden"
want "from the databases" "$(visit 8003 171.25.193.25)" "country=SE vpn=0 tor=1 error= matched=tor"
echo "ok: Caddy ${version} runs the module, by the API and from MMDB files"
