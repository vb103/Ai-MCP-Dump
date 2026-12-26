#!/system/bin/sh
MODDIR=${0%/*}
STATE=/data/adb/aimcpdump
echo "=== Ai-MCP-Dump LAN Endpoints ==="
ip -4 -o addr show scope global 2>/dev/null | awk '{print "  " $2 ": " $4}'
if [ -f "$STATE/config.json" ]; then
  echo "=== Config ($STATE/config.json) ==="
  cat "$STATE/config.json"
fi
echo "=== Status ==="
if [ -S "$STATE/agent.sock" ]; then
  "$MODDIR/bin/ai-dump-agent" ctl status --socket "$STATE/agent.sock"
else
  echo "ai-dump-agent socket not active ($STATE/agent.sock)"
  "$MODDIR/bin/ai-dump-agent" doctor
fi
