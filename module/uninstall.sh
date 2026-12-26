#!/system/bin/sh
STATE=/data/adb/aimcpdump
touch "$STATE/service.stop" 2>/dev/null
rm -rf "$STATE"
