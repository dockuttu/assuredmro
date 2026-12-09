#!/usr/bin/env bash
# deploy.sh — git-based deploy for assuredmro.com (runs ON the VPS from /root/assuredmro-src)
set -euo pipefail
SRC="${SRC:-/root/assuredmro-src}"
LIVE="${LIVE:-/root/assuredmro}"
BRANCH="${BRANCH:-main}"
cd "$SRC"
echo "==> Pulling latest ($BRANCH)"
git fetch origin --quiet || { echo "!! git fetch failed — aborting, live site untouched"; exit 1; }
git reset --hard "origin/$BRANCH"
echo "    now at: $(git rev-parse --short HEAD) — $(git log -1 --pretty=%s)"
echo "==> ABIM board-certification badge in every footer"
python3 abim_badge.py site

mkdir -p "$LIVE"
echo "==> Promoting to live ($LIVE/site)"
rm -rf "$LIVE/site.new"; cp -a site "$LIVE/site.new"
rm -rf "$LIVE/site.old"; [ -d "$LIVE/site" ] && mv "$LIVE/site" "$LIVE/site.old"
mv "$LIVE/site.new" "$LIVE/site"
cp -f docker-compose.yml "$LIVE/docker-compose.yml"
echo "==> Client results portal (assuredmro.com/portal)"
rm -rf "$LIVE/portal-src"; cp -a portal "$LIVE/portal-src"
mkdir -p "$LIVE/portal-data" && chown 1000:1000 "$LIVE/portal-data" && chmod 700 "$LIVE/portal-data"
mkdir -p /root/backups; cp -f portal/backup-portal.sh /root/backup-portal.sh && chmod +x /root/backup-portal.sh
( crontab -l 2>/dev/null | grep -q backup-portal.sh ) || ( crontab -l 2>/dev/null; echo "23 2 * * * /root/backup-portal.sh >> /root/backups/portal-backup.log 2>&1" ) | crontab -
# auto-deploy: make sure the every-2-minutes job also watches this repo
if [ -f /root/autodeploy.sh ] && ! grep -q assuredmro-src /root/autodeploy.sh; then
  sed -i 's#for src in /root/hhghealth-src#for src in /root/assuredmro-src /root/hhghealth-src#' /root/autodeploy.sh
fi
cd "$LIVE" && docker compose up -d --build --force-recreate --remove-orphans
docker ps --format 'table {{.Names}}\t{{.Status}}' | grep -E 'NAMES|assuredmro' || true
echo "==> Deploy complete. Rollback: rm -rf $LIVE/site && mv $LIVE/site.old $LIVE/site && cd $LIVE && docker compose up -d --force-recreate"
