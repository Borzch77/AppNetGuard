import subprocess
import json
import sys
import os
import time

from common import (APPSCACHE, WORK, read_json, write_json, base_env,
                    ensure_dir, write_text)

STALE = 7 * 24 * 3600          # список приложений обновляем раз в неделю
LOCK = os.path.join(WORK, "apps.scan.lock")


def _pm(args):
    try:
        return subprocess.run(["pm"] + args, capture_output=True, text=True,
                              timeout=60, env=base_env()).stdout
    except Exception:
        return ""


def _pretty(pkg):
    parts = [p for p in pkg.split(".") if p]
    drop = {"com", "org", "net", "io", "android", "app", "apps", "mobile",
            "inc", "co", "client", "the", "and", "x"}
    cand = [p for p in parts if p.lower() not in drop]
    if not cand:
        cand = parts[-1:]
    name = " ".join(cand).replace("_", " ").replace("-", " ")
    name = " ".join(w[:1].upper() + w[1:] for w in name.split())
    return (name[:42] if name else pkg)


def _parse(out, system):
    apps = []
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("package:"):
            continue
        body = line[len("package:"):]
        uid = "0"
        pkg = body
        if " uid:" in body:
            pkg, uid = body.split(" uid:", 1)
            uid = uid.split()[0]
        apps.append({"pkg": pkg, "uid": uid, "name": _pretty(pkg),
                     "system": system})
    return apps


def _read_cache():
    cache = read_json(APPSCACHE, {})
    if isinstance(cache, list):
        cache = {"ts": 0, "apps": cache}
    if not isinstance(cache, dict):
        cache = {}
    if not isinstance(cache.get("apps"), list):
        cache["apps"] = []
    return cache


def _lock_pid():
    try:
        with open(LOCK, "r") as f:
            return int((f.read() or "0").strip())
    except Exception:
        return 0


def _alive(pid):
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except Exception:
        return False


def scanning():
    pid = _lock_pid()
    if _alive(pid):
        return True
    # замок мог остаться после падения — считаем активным только недавний
    try:
        return time.time() - os.path.getmtime(LOCK) < 20
    except Exception:
        return False


def _start_scan():
    ensure_dir()
    pid = _lock_pid()
    if _alive(pid):
        return False
    try:
        if os.path.exists(LOCK):
            os.remove(LOCK)
        fd = os.open(LOCK, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    except Exception:
        return False
    with os.fdopen(fd, "w") as f:
        f.write("0")
    try:
        py = os.path.join(os.path.dirname(os.path.abspath(__file__)), "py")
        subprocess.Popen([py, os.path.abspath(__file__), "scan"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         stdin=subprocess.DEVNULL, start_new_session=True,
                         env=os.environ.copy())
        return True
    except Exception:
        try:
            os.remove(LOCK)
        except Exception:
            pass
        return False


def _write_pid():
    write_text(LOCK, str(os.getpid()))


def _enumerate():
    third = _parse(_pm(["list", "packages", "-3", "-U"]), False)
    system = _parse(_pm(["list", "packages", "-s", "-U"]), True)
    seen = set()
    merged = []
    for a in third + system:
        if a["pkg"] in seen:
            continue
        seen.add(a["pkg"])
        merged.append(a)
    counts = {}
    for a in merged:
        counts[a["uid"]] = counts.get(a["uid"], 0) + 1
    for a in merged:
        a["shared"] = counts.get(a["uid"], 1) > 1
    # Порядок фиксируем один раз, чтобы список не прыгал при загрузке имён.
    merged.sort(key=lambda x: (x["system"], x["pkg"].lower()))
    return merged


def scan(force=False):
    _write_pid()
    cache = _read_cache()
    old_ts = cache.get("ts", 0)
    old_names = {}
    for a in cache.get("apps", []):
        if isinstance(a, dict) and a.get("pkg") and a.get("name"):
            old_names[a["pkg"]] = a["name"]
    apps = _enumerate()
    for a in apps:
        if a["pkg"] in old_names:
            a["name"] = old_names[a["pkg"]]
    total = len(apps)
    data = {
        "ts": old_ts, "apps": apps, "scanning": True,
        "progress": 0, "labeled": 0, "total": total,
        "started": time.time(),
    }
    write_json(APPSCACHE, data)

    # Медленно уточняем названия в фоне. Иконки не трогаем: они кэшируются
    # отдельно и загружаются один раз при показе.
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from procs import _label
    except Exception:
        _label = None

    labeled = 0
    if _label:
        for i, a in enumerate(apps):
            try:
                label = _label(a.get("pkg", ""))
            except Exception:
                label = ""
            if label:
                a["name"] = label
                labeled += 1
            if (i + 1) % 3 == 0 or i == total - 1:
                data["progress"] = i + 1
                data["labeled"] = labeled
                write_json(APPSCACHE, data)

    data["ts"] = time.time()
    data["scanning"] = False
    data["progress"] = total
    data["labeled"] = labeled
    data["finished"] = time.time()
    write_json(APPSCACHE, data)
    try:
        os.remove(LOCK)
    except Exception:
        pass
    return data


def state(start_if_needed=True):
    cache = _read_cache()
    apps = cache.get("apps", [])
    ts = cache.get("ts", 0)
    alive = scanning()
    stale = (not apps) or (time.time() - ts > STALE)
    if start_if_needed and stale and not alive:
        _start_scan()
        alive = True
    return {
        "ok": True,
        "apps": apps,
        "meta": {
            "ts": ts,
            "age": int(time.time() - ts) if ts else -1,
            "stale": bool(stale),
            "scanning": bool(alive),
            "progress": cache.get("progress", len(apps)),
            "labeled": cache.get("labeled", 0),
            "total": cache.get("total", len(apps)),
        },
    }


def refresh():
    pid = _lock_pid()
    if not _alive(pid):
        try:
            if os.path.exists(LOCK):
                os.remove(LOCK)
        except Exception:
            pass
        _start_scan()
    return state(start_if_needed=False)


def get_apps(force=False):
    if force:
        cache = _read_cache()
        if not scanning() or not cache.get("apps"):
            scan()
    elif not scanning() and (not _read_cache().get("apps") or
                             time.time() - _read_cache().get("ts", 0) > STALE):
        scan()
    return _read_cache().get("apps", [])


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "state":
        out = state()
    elif cmd == "refresh":
        out = refresh()
    elif cmd == "scan":
        out = scan(force=True)
    else:
        out = get_apps("--force" in sys.argv)
    print(json.dumps(out, ensure_ascii=False))
