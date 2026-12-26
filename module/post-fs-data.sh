#!/system/bin/sh
MODDIR=${0%/*}
BUSYBOX=/data/adb/ksu/bin/busybox
export ASH_STANDALONE=1
# Detach watchdog and inherited stdio so post-fs-data never blocks boot.
"$BUSYBOX" nohup "$BUSYBOX" sh "$MODDIR/watchdog.sh" </dev/null >/dev/null 2>&1 &
