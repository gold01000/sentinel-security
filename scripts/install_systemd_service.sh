#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
unit_source="$project_dir/systemd/sentinel-security.service"
unit_target="/etc/systemd/system/sentinel-security.service"

if [[ ! -f "$unit_source" ]]; then
  echo "서비스 파일을 찾을 수 없습니다: $unit_source" >&2
  exit 1
fi

# Run as the user who installs, unless SENTINEL_USER names another account.
service_user="${SENTINEL_USER:-$(id -un)}"
service_group="$(id -gn "$service_user")"
if [[ "$service_user" == "root" ]]; then
  echo "root로 실행하지 않습니다. 일반 사용자로 실행하거나 SENTINEL_USER=<계정>을 지정하세요." >&2
  exit 1
fi
if [[ "$project_dir" == *"|"* ]]; then
  echo "프로젝트 경로에 '|' 문자가 있어 설치할 수 없습니다: $project_dir" >&2
  exit 1
fi
rendered="$(mktemp)"
trap 'rm -f "$rendered"' EXIT
sed -e "s|@SERVICE_USER@|$service_user|g" -e "s|@SERVICE_GROUP@|$service_group|g" \
    -e "s|@PROJECT_DIR@|$project_dir|g" "$unit_source" > "$rendered"
sudo install -o root -g root -m 0644 "$rendered" "$unit_target"
sudo systemctl daemon-reload
# Release port 8787 if Sentinel was started manually with python/nohup.
pkill -INT -f '^python3 run.py( --port 8787)?$' 2>/dev/null || true
for _ in {1..20}; do
  pgrep -f '^python3 run.py( --port 8787)?$' >/dev/null || break
  sleep 0.25
done
sudo systemctl enable --now sentinel-security.service
sudo systemctl --no-pager --full status sentinel-security.service
