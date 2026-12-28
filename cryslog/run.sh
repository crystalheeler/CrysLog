#!/bin/sh
# CrysLog start script.
set -u
LOG_ROOT=/share/syslog
mkdir -p "$LOG_ROOT" /data/reports /config/certs
python3 -I /app/migrate.py
python3 -I /app/render_conf.py || { echo "configuration error, see above"; sleep 60; exit 1; }
RETENTION=$(python3 -I -c 'import sys;sys.path.insert(0,"/app");import common;print(int(common.load_options()["log_retention_days"]))')
echo "log retention: $RETENTION days"
( while true; do
  find "$LOG_ROOT" -type f -name '*.log' -mtime +1 -exec gzip -f {} \; 2>/dev/null
  find "$LOG_ROOT" -type f -mtime +"$RETENTION" -delete 2>/dev/null
  find "$LOG_ROOT" -mindepth 2 -type d -empty -delete 2>/dev/null
  sleep 86400
done ) &
( while true; do python3 -I -u /app/watcher.py; echo "watcher exited, restarting in 10 s"; sleep 10; done ) >> "$LOG_ROOT/security_watcher.log" 2>&1 &
( while true; do python3 -I -u /app/server.py; echo "report server exited, restarting in 10 s"; sleep 10; done ) >> "$LOG_ROOT/security_watcher.log" 2>&1 &
( nice -n 19 python3 -I -u /app/history.py ) >> "$LOG_ROOT/security_watcher.log" 2>&1 &
exec syslog-ng -F --no-caps -f /etc/syslog-ng/syslog-ng.conf
