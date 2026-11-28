#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
image=nginx:1.28-alpine
docker image inspect "$image" >/dev/null || {
  echo "Download the official test image with: docker pull $image" >&2
  exit 1
}
mkdir -p runtime
work=$(mktemp -d "$PWD/runtime/nginx-XXXXXX")
network="deception-${work##*-}"
normal=
flagged=
gateway=
network_id=
cleanup() {
  for container in "$gateway" "$flagged" "$normal"; do
    if [[ -n "$container" ]]; then
      docker rm -f "$container" >/dev/null 2>&1 || true
    fi
  done
  if [[ -n "$network_id" ]]; then
    docker network rm "$network_id" >/dev/null 2>&1 || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT
network_id=$(docker network create --internal "$network")
normal=$(docker run --detach --network "$network" --entrypoint sleep "$image" 180)
flagged=$(docker run --detach --network "$network" --entrypoint sleep "$image" 180)
client_ip() {
  docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"
}
python3 -c 'from pathlib import Path; from demo import build_policy; import sys; build_policy(Path(sys.argv[1]), sys.argv[2], sys.argv[3])' \
  "$work" "$(client_ip "$flagged")" "$(client_ip "$normal")"
sed -e 's@/etc/nginx/deception/risky.geo@/etc/nginx/lab/risky.geo@' \
    -e 's/127.0.0.1:18080/18080/' nginx/deception.conf.example > "$work/deception.conf"
cat > "$work/nginx.conf" <<'EOF'
events {}
http {
    include /etc/nginx/lab/deception.conf;
    server {
        listen 127.0.0.1:18081;
        return 200 "web";
    }
    server {
        listen 127.0.0.1:18082;
        return 200 "honeypot";
    }
}
EOF
gateway=$(docker run --detach --network "$network" --network-alias gateway \
  --mount "type=bind,source=$work,target=/etc/nginx/lab,readonly" \
  --entrypoint nginx "$image" -c /etc/nginx/lab/nginx.conf -g 'daemon off;')
docker exec "$gateway" nginx -t -c /etc/nginx/lab/nginx.conf
check_route() {
  local container=$1 expected=$2 observed
  observed=$(docker exec "$container" wget -qO- http://gateway:18080/)
  if [[ "$observed" != "$expected" ]]; then
    printf 'Expected %s, got %s\n' "$expected" "$observed" >&2
    return 1
  fi
  printf '%s -> %s\n' "$(client_ip "$container")" "$observed"
}
check_route "$normal" web
check_route "$flagged" honeypot
echo 'PASS: Nginx routed the two source IPs to different upstreams'
