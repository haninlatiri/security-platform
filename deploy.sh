#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
mkdir -p data/cache sources
if [ ! -f .env ]; then
  umask 077
  printf 'PLATFORM_API_KEY=%s\n' "$(python3 -c 'import secrets; print(secrets.token_urlsafe(36))')" > .env
fi
docker network inspect security-lab >/dev/null 2>&1 || docker network create security-lab
docker network connect security-lab juice-shop 2>/dev/null || true
docker start juice-shop >/dev/null
docker update --restart unless-stopped juice-shop >/dev/null
revision=$(docker inspect juice-shop --format '{{index .Config.Labels "org.opencontainers.image.revision"}}')
if [ ! -d sources/juice-shop/.git ]; then
  git clone https://github.com/juice-shop/juice-shop.git sources/juice-shop
  git -C sources/juice-shop checkout "$revision"
fi
for pair in semgrep:semgrep/semgrep:latest trivy:aquasec/trivy:latest zap:ghcr.io/zaproxy/zaproxy:stable; do
  tool=${pair%%:*}; image=${pair#*:}
  variable=$(printf '%s_IMAGE' "$tool" | tr '[:lower:]' '[:upper:]')
  if ! grep -q "^${variable}=" .env; then
    if [ -f config/images.lock.json ]; then
      image=$(python3 -c 'import json,sys; print(json.load(open("config/images.lock.json"))[sys.argv[1]])' "$variable")
    fi
    docker pull "$image"
    digest=$(docker image inspect "$image" --format '{{index .RepoDigests 0}}')
    printf '%s=%s\n' "$variable" "$digest" >> .env
  fi
done
if ! grep -q '^TARGET_IMAGE=' .env; then
  printf 'TARGET_IMAGE=%s\n' "$(docker inspect juice-shop --format '{{.Image}}')" >> .env
fi
if [ ! -f data/target-image.tar ]; then
  docker save -o data/target-image.tar "$(docker inspect juice-shop --format '{{.Image}}')"
fi
if ! grep -q '^BENCHMARK_BASE_IMAGE=' .env; then
  base_image=$(python3 -c 'import json; print(json.load(open("config/images.lock.json"))["BENCHMARK_BASE_IMAGE"])' 2>/dev/null || printf node:22-alpine)
  docker pull "$base_image"
  printf 'BENCHMARK_BASE_IMAGE=%s\n' "$(docker image inspect "$base_image" --format '{{index .RepoDigests 0}}')" >> .env
fi
for service in api worker; do
  if [ "$service" = api ]; then
    command="$PWD/.venv/bin/uvicorn platform_app.api:app --host 127.0.0.1 --port 8001"
  else
    command="$PWD/.venv/bin/python -m platform_app.worker"
  fi
  sudo tee "/etc/systemd/system/security-platform-${service}.service" >/dev/null <<EOF
[Unit]
Description=Security Platform ${service}
After=network-online.target docker.service
Requires=docker.service
[Service]
User=ubuntu
WorkingDirectory=$PWD
EnvironmentFile=$PWD/.env
ExecStart=$command
Restart=on-failure
RestartSec=5
UMask=0077
[Install]
WantedBy=multi-user.target
EOF
done
sudo systemctl daemon-reload
sudo systemctl enable --now security-platform-api security-platform-worker
sudo systemctl restart security-platform-api security-platform-worker
curl --retry 10 --retry-connrefused --retry-delay 1 -fsS http://127.0.0.1:8001/health
