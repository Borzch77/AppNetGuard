#!/system/bin/sh
# Автозапуск AppNet Guard: восстанавливаем правила блокировки после перезагрузки.
MODDIR=${0%/*}
BACKEND="$MODDIR/backend"
[ -d /data/appnet.guard ] && chmod 700 /data/appnet.guard 2>/dev/null
[ -x "$BACKEND/py" ] || exit 0
rm -f /data/appnet.guard/hunt.pid
if [ -f /data/appnet.guard/enabled ] && [ "$(cat /data/appnet.guard/enabled 2>/dev/null)" = "0" ]; then
    exit 0
fi
if [ -f /data/appnet.guard/rules.json ]; then
    "$BACKEND/py" "$BACKEND/apply_rules.py" restore >/dev/null 2>&1
fi
"$BACKEND/py" "$BACKEND/hunt.py" restore_blocks >/dev/null 2>&1
