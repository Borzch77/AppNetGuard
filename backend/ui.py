import os
import sys
import time
import json
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
PY = os.path.join(HERE, "py")
BACKEND = HERE
WORK = "/data/appnet.guard"


def clear():
    os.system("clear")


def run_bg(args):
    subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True)


def load_apps():
    out = subprocess.run([PY, os.path.join(BACKEND, "get_apps.py")],
                         capture_output=True, text=True).stdout
    try:
        return json.loads(out)
    except Exception:
        return []


def do_monitor(app, duration):
    print("\nЗапуск мониторинга для %s (UID %s) на %s c..." % (app["name"], app["uid"], duration))
    run_bg([PY, os.path.join(BACKEND, "monitor.py"), str(app["uid"]), str(duration)])
    print("Мониторинг идёт в фоне. Прогресс: cat %s/state.json" % WORK)


def main_menu():
    apps = []
    while True:
        clear()
        print("\033[96m=== AppNet Guard ===\033[0m")
        print("1. Показать приложения")
        print("2. Найти приложение")
        print("3. Снять все блокировки")
        print("q. Выход")
        choice = input("\nВыбор: ").strip()

        if choice == "1":
            if not apps:
                apps = load_apps()
            clear()
            print("=== Приложения ===")
            for i, a in enumerate(apps[:60]):
                mark = " [системное]" if a.get("system") else ""
                print("%d. %s (%s) UID %s%s" % (i, a["name"], a["pkg"], a["uid"], mark))
            idx = input("\nНомер для мониторинга (Enter — назад): ").strip()
            if idx.isdigit() and int(idx) < len(apps):
                dur = input("Длительность, сек [300]: ").strip() or "300"
                do_monitor(apps[int(idx)], int(dur) if dur.isdigit() else 300)
                input("Enter...")

        elif choice == "2":
            q = input("Поиск: ").strip().lower()
            if not apps:
                apps = load_apps()
            res = [a for a in apps if q in a["name"].lower() or q in a["pkg"].lower()]
            for i, a in enumerate(res[:40]):
                print("%d. %s (%s) UID %s" % (i, a["name"], a["pkg"], a["uid"]))
            idx = input("Номер (Enter — назад): ").strip()
            if idx.isdigit() and int(idx) < len(res):
                dur = input("Длительность, сек [300]: ").strip() or "300"
                do_monitor(res[int(idx)], int(dur) if dur.isdigit() else 300)
                input("Enter...")

        elif choice == "3":
            subprocess.run([PY, os.path.join(BACKEND, "apply_rules.py"), "clear"])
            input("Готово. Enter...")

        elif choice in ("q", "Q", ""):
            break


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "apps":
        print(json.dumps(load_apps(), ensure_ascii=False))
    else:
        main_menu()
