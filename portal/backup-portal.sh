#!/usr/bin/env bash
# Nightly copy of the results portal (database + uploaded reports). Cron on the VPS:
#   23 2 * * * /root/backup-portal.sh >> /root/backups/portal-backup.log 2>&1
set -euo pipefail
mkdir -p /root/backups/portal
chmod 700 /root/backups/portal
docker exec assuredmro-portal python -c "import sqlite3;s=sqlite3.connect('/data/portal.db');d=sqlite3.connect('/data/backup.db');s.backup(d);d.close()"
day=$(date +%F)
tar -czf "/root/backups/portal/portal-$day.tgz" -C /root/assuredmro/portal-data backup.db files secret.key
rm -f /root/assuredmro/portal-data/backup.db
chmod 600 "/root/backups/portal/portal-$day.tgz"
find /root/backups/portal -name 'portal-*.tgz' -mtime +90 -delete
echo "$(date) portal backup ok"
