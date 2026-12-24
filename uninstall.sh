#!/system/bin/sh
# При удалении модуля снимаем все правила, останавливаем охоту и убираем компаньон.
B=/data/adb/modules/appnet_guard/backend

cleanup_ipt() {
    t=$1
    command -v "$t" >/dev/null 2>&1 || return 0
    # снимаем переходы OUTPUT на цепочки модуля
    "$t" -S OUTPUT 2>/dev/null | sed -n 's/^-A OUTPUT //p' | while read -r r; do
        case "$r" in
            *APPNET_*) "$t" -D OUTPUT $r >/dev/null 2>&1 ;;
        esac
    done
    # удаляем сами цепочки
    "$t" -S 2>/dev/null | sed -n 's/^-N \(APPNET[A-Za-z0-9_]*\)$/\1/p' | while read -r c; do
        "$t" -F "$c" >/dev/null 2>&1
        "$t" -X "$c" >/dev/null 2>&1
    done
}

if [ -x "$B/py" ]; then
    "$B/py" "$B/hunt.py" stop >/dev/null 2>&1
    "$B/py" "$B/hunt.py" clear_blocks >/dev/null 2>&1
    "$B/py" "$B/apply_rules.py" clear >/dev/null 2>&1
fi
# Fallback и добивка: backend мог уже не запуститься.
cleanup_ipt iptables
cleanup_ipt ip6tables
rm -f /data/adb/ksu/bin/guard
am stop-service -n io.appnet.guard.hunter/.HunterService >/dev/null 2>&1
pm uninstall io.appnet.guard.hunter >/dev/null 2>&1
rm -rf /data/appnet.guard
