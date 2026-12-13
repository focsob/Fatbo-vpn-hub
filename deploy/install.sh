#!/bin/bash
set -euo pipefail
apt-get update && apt-get install -y docker.io docker-compose-v2 ufw
ufw allow 80,443,8443/tcp; ufw allow 3478/udp; ufw allow OpenSSH; ufw --force enable
mkdir -p headscale
[ -f headscale/config.yaml ] || echo "Create headscale/config.yaml from upstream example, set server_url https://$DOMAIN:8443 and derp embedded enabled" 
docker compose up -d
