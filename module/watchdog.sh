#!/system/bin/sh
MODDIR=${0%/*}

# Keep state & flock outside the module directory so upgrades do not spawn a duplicate watchdog.
umask 077
STATE=/data/adb/aimcpdump
[ ! -L "$STATE" ] || exit 1
mkdir -p "$STATE/dumps" || exit 1
chmod 0700 "$STATE" || exit 1
[ ! -L "$STATE/service.log" ] || exit 1
[ ! -L "$STATE/service.lock" ] || exit 1
exec 9>>"$STATE/service.lock" || exit 1
flock -n 9 || exit 0
rm -f "$STATE/service.stop" || exit 1

if [ ! -f "$STATE/config.json" ]; then
  cat >"$STATE/config.json" <<'EOF'
{
  "lan_tcp": true,
  "bind_addr": "0.0.0.0",
  "tcp_port": 18790,
  "discovery": true,
  "discovery_port": 18791,
  "device_name": null,
  "token": null
}
EOF
  chmod 0600 "$STATE/config.json"
fi

PID=
stopping() {
  [ -n "$PID" ] && kill -TERM "$PID" 2>/dev/null
  [ -n "$PID" ] && wait "$PID" 2>/dev/null
  exit 0
}
trap stopping TERM INT
trap '' HUP

check_stop() {
  if [ -f "$STATE/service.stop" ] || [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ]; then
    stopping
  fi
}

DELAY=1
while [ ! -f "$MODDIR/disable" ] && [ ! -f "$MODDIR/remove" ]; do
  check_stop
  START=$(date +%s)
  "$MODDIR/bin/ai-dump-agent" daemon --socket "$STATE/agent.sock" --config "$STATE/config.json" --dump-dir "$STATE/dumps" 9>&- >"$STATE/service.log" 2>&1 &
  PID=$!
  while kill -0 "$PID" 2>/dev/null; do
    check_stop
    sleep 1
  done
  wait "$PID"
  RESULT=$?
  PID=
  case "$RESULT" in
    0) exit 0 ;;
  esac
  NOW=$(date +%s)
  [ $((NOW - START)) -ge 60 ] && DELAY=1
  REMAINING=$DELAY
  while [ "$REMAINING" -gt 0 ]; do
    check_stop
    sleep 1
    REMAINING=$((REMAINING - 1))
  done
  DELAY=$((DELAY * 2))
  [ "$DELAY" -gt 60 ] && DELAY=60
done
