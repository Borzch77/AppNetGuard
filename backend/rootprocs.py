"""Список root-процессов с загрузкой CPU (в стиле top).

Два замера /proc/<pid>/stat с интервалом, чтобы получить мгновенную
загрузку CPU. Показываются только процессы с UID 0: сам модуль, KernelSU,
его демоны и прочие root-службы.
"""
import json
import os
import re
import sys
import time

HZ = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
CACHE = "/data/appnet.guard/rootprocs.cache"
MAX_AGE = 20.0


def _load_cache():
    try:
        with open(CACHE, "r") as f:
            d = json.load(f)
        t = float(d["t"])
        ticks = {int(k): int(v) for k, v in d["ticks"].items()}
        return t, ticks
    except Exception:
        return 0.0, {}


def _save_cache(t, procs):
    tmp = CACHE + ".tmp"
    try:
        with open(tmp, "w") as f:
            json.dump({"t": t, "ticks": {str(p): v["ticks"] for p, v in procs.items()}}, f)
        os.replace(tmp, CACHE)
    except Exception:
        pass



def _readlink(path):
    try:
        return os.readlink(path)
    except Exception:
        return ""


def _read(path):
    try:
        with open(path, "r") as f:
            return f.read()
    except Exception:
        return ""


def _procs(meta=True):
    """Снимок root-процессов.

    Сначала читается только /proc/<pid>/status: так не-root процессы
    (их большинство) отсеиваются до чтения stat и cmdline. При meta=False
    (первый замер для дельты CPU) cmdline вообще не читается — нужны
    только тики.
    """
    out = {}
    try:
        entries = os.scandir("/proc")
    except Exception:
        return out
    with entries:
        for entry in entries:
            name = entry.name
            if not name.isdigit():
                continue
            pid = int(name)
            status = _read(entry.path + "/status")
            if not status:
                continue
            uid = ""
            mem = 0
            comm = ""
            for line in status.splitlines():
                if line.startswith("Uid:"):
                    uid = line.split()[1]
                    if uid != "0":
                        break
                elif line.startswith("VmRSS:"):
                    try:
                        mem = int(line.split()[1])
                    except Exception:
                        mem = 0
                elif line.startswith("Name:"):
                    comm = line.split(":", 1)[1].strip()
            if uid != "0":
                continue
            stat = _read(entry.path + "/stat")
            if not stat:
                continue
            try:
                rest = stat.rsplit(")", 1)[1].split()
                ticks = int(rest[11]) + int(rest[12])
            except Exception:
                continue
            if not meta:
                out[pid] = {"ticks": ticks}
                continue
            cmd = _read(entry.path + "/cmdline").replace("\x00", " ").strip()
            # Пустой cmdline — поток ядра (kworker, irq/* и т.п.), не root-демон.
            if not cmd:
                continue
            if not comm:
                comm = cmd.split(" ")[0]
            out[pid] = {"pid": pid, "name": comm, "uid": uid, "cmd": cmd,
                        "ticks": ticks, "mem": mem}
    return out


# ---------- описание процесса (окно «параметры») ----------

_STATES = {"R": "выполняется", "S": "спит", "D": "ждёт ввода-вывода",
           "Z": "зомби", "T": "остановлен", "t": "остановлен трассировщиком",
           "I": "простаивает", "X": "завершён"}

_RULES = [
    (("init",), "init: первый процесс системы (PID 1), запускает службы и монтирует разделы."),
    (("kthreadd",), "kthreadd: создаёт потоки ядра."),
    (("ksud",), "KernelSU: демон root-доступа, обслуживает модули и su."),
    (("magisk",), "Magisk: root-менеджер, монтирует модули и выдаёт su."),
    (("appnet",), "AppNet Guard: служба файрвола (backend, охота на рекламу, tcpdump)."),
    (("tcpdump",), "tcpdump: пишет пакеты для окон «Пакеты» и «Охота на рекламу»."),
    (("netd",), "netd: сетевой демон Android — маршруты, iptables, DNS, статистика."),
    (("logd",), "logd: системный журнал Android (logcat)."),
    (("zygote",), "zygote: прародитель процессов приложений, форкает их из себя."),
    (("surfaceflinger",), "surfaceflinger: композитор графики, собирает кадры на экран."),
    (("installd",), "installd: установка и удаление APK, подготовка каталогов данных."),
    (("vold",), "vold: монтирование разделов, шифрование и внешние накопители."),
    (("adbd",), "adbd: отладка по USB/ADB, может выполнять shell-команды."),
    (("busybox", "busybox"), "busybox: набор unix-утилит, часто используется скриптами модуля."),
    (("su",), "su: выдача root-прав другому процессу."),
    (("sh", "bash", "dash"), "Оболочка: выполняет команды, в том числе от root."),
    (("python", "py", "uv", "bb"), "Скрипт или интерпретатор — обычно часть модуля или скрипта."),
    (("top", "ps", "ss", "awk", "grep", "sed", "cat", "ls"), "Системная утилита: разовый сбор информации."),
]

_PKG_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+){2,}")
_APP_PATH_RE = re.compile(r"/data/(?:user/\d+/)?(?:app|data)/(?:~~[^/]+/)?([a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)+)")
_SKIP_EXT = (".so", ".apk", ".odex", ".vdex", ".art", ".oat", ".jar", ".db",
             ".xml", ".json", ".cfg", ".conf", ".txt", ".log", ".sh", ".py")


def _guess_pkg(cmd, exe, cwd):
    for text in (cmd, exe, cwd):
        m = _APP_PATH_RE.search(text or "")
        if m:
            return re.sub(r"-\w+$", "", m.group(1))
    for text in (cmd, exe, cwd):
        for m in _PKG_RE.finditer(text or ""):
            cand = m.group(0)
            if cand.lower().endswith(_SKIP_EXT):
                continue
            if cand.count(".") < 2:
                continue
            return cand
    return ""


def _describe(name, cmd, exe):
    low = ("%s %s %s" % (name or "", cmd or "", exe or "")).lower()
    words = re.split(r"[\s/]+", low)
    for keys, text in _RULES:
        for k in keys:
            if k in words or (len(k) > 3 and k in low):
                return text
    tail = (cmd or exe or "").strip()
    if tail:
        return ("Root-процесс «%s». Команда: %s. Если компонент незнаком, "
                "проверьте путь exe и cgroup — по ним видно, кто его запустил."
                % (name or "?", tail[:300]))
    return "Root-процесс без командной строки: обычно поток ядра или демон."


def _uptime():
    try:
        with open("/proc/uptime", "r") as f:
            return float(f.read().split()[0])
    except Exception:
        return 0.0


def info(pid):
    """Подробности об одном процессе: параметры, описание, пакет."""
    pid = int(pid)
    base = "/proc/%d" % pid
    status = _read(base + "/status")
    if not status:
        return {"ok": False, "error": "Процесс не найден: он мог завершиться."}
    st = {}
    for line in status.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            st[k.strip()] = v.strip()
    cmd = _read(base + "/cmdline").replace("\x00", " ").strip()
    stat = _read(base + "/stat")
    state, start_ticks = "", 0
    try:
        rest = stat.rsplit(")", 1)[1].split()
        state = rest[0]
        start_ticks = int(rest[19])
    except Exception:
        pass
    exe = _readlink(base + "/exe")
    cwd = _readlink(base + "/cwd")
    root = _readlink(base + "/root")
    oom = _read(base + "/oom_score_adj").strip()
    selinux = _read(base + "/attr/current").replace("\x00", "").strip()
    cgroup = ", ".join(x.split(":", 2)[-1] for x in _read(base + "/cgroup").splitlines() if x.strip())[:300]
    fds = sockets = 0
    try:
        for fd in os.listdir(base + "/fd"):
            fds += 1
            if _readlink(base + "/fd/" + fd).startswith("socket:["):
                sockets += 1
    except Exception:
        pass
    up = _uptime()
    started = max(0, int(up - start_ticks / float(HZ))) if start_ticks else 0
    uid = (st.get("Uid") or "").split()
    gid = (st.get("Gid") or "").split()
    name = st.get("Name") or (cmd.split(" ")[0] if cmd else "")
    pkg = _guess_pkg(cmd, exe, cwd)
    try:
        rss = int((st.get("VmRSS") or "0 kB").split()[0])
    except Exception:
        rss = 0
    try:
        vsz = int((st.get("VmSize") or "0 kB").split()[0])
    except Exception:
        vsz = 0
    return {
        "ok": True, "pid": pid, "ppid": st.get("PPid") or "?",
        "name": name, "state": _STATES.get(state, state or "?"),
        "uid": uid[0] if uid else "", "gid": gid[0] if gid else "",
        "threads": st.get("Threads") or "?", "rss_kb": rss, "vsz_kb": vsz,
        "uptime": started, "oom": oom, "selinux": selinux, "cgroup": cgroup,
        "cmd": cmd, "exe": exe, "cwd": cwd, "root": root,
        "fds": fds, "sockets": sockets, "pkg": pkg,
        "pkg_dir": "/data/data/" + pkg if pkg else "",
        "descr": _describe(name, cmd, exe),
    }


def sample(interval=0.7):
    try:
        interval = max(0.3, min(3.0, float(interval)))
    except Exception:
        interval = 0.7
    # Предыдущий снимок сохраняется между вызовами: тогда достаточно
    # одного обхода /proc вместо двух и не нужен sleep.
    old_t, old_ticks = _load_cache()
    now = time.time()
    if old_ticks and 0.2 <= now - old_t <= MAX_AGE:
        first = old_ticks
        dt = now - old_t
        second = _procs(meta=True)
    else:
        first = {pid: p["ticks"] for pid, p in _procs(meta=False).items()}
        t0 = time.time()
        time.sleep(interval)
        second = _procs(meta=True)
        dt = time.time() - t0
    dt = max(0.1, dt)
    _save_cache(time.time(), second)
    procs = []
    for pid, cur in second.items():
        base = first.get(pid, cur["ticks"])
        used = max(0, cur["ticks"] - base)
        cpu = used / (dt * HZ) * 100.0
        procs.append({
            "pid": pid,
            "name": cur["name"],
            "uid": cur["uid"],
            "cmd": (cur["cmd"] or cur["name"])[:200],
            "cpu": round(cpu, 1),
            "mem": cur["mem"],
        })
    procs.sort(key=lambda x: (-x["cpu"], x["pid"]))
    return {"ok": True, "cores": os.cpu_count() or 0,
            "elapsed": round(dt, 2), "total": len(procs),
            "procs": procs}


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "info":
        try:
            pid = int(sys.argv[2])
        except Exception:
            print(json.dumps({"ok": False, "error": "Не указан PID."}))
            return
        print(json.dumps(info(pid), ensure_ascii=False))
        return
    interval = sys.argv[1] if len(sys.argv) > 1 else "0.7"
    print(json.dumps(sample(interval), ensure_ascii=False))


if __name__ == "__main__":
    main()
