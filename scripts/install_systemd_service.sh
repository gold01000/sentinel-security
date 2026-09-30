#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
unit_source="$project_dir/systemd/sentinel-security.service"
unit_target="/etc/systemd/system/sentinel-security.service"

if [[ ! -f "$unit_source" ]]; then
  echo "서비스 파일을 찾을 수 없습니다: $unit_source" >&2
  exit 1
fi

sudo install -o root -g root -m 0644 "$unit_source" "$unit_target"
sudo systemctl daemon-reload
# Release port 8787 if Sentinel was started manually with python/nohup.
pkill -INT -f '^python3 run.py( --port 8787)?$' 2>/dev/null || true
for _ in {1..20}; do
  pgrep -f '^python3 run.py( --port 8787)?$' >/dev/null || break
  sleep 0.25
done
sudo systemctl enable --now sentinel-security.service
sudo systemctl --no-pager --full status sentinel-security.service
