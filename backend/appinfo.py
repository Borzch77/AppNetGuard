"""Подробный анализ приложения для панели управления.

Собирает сведения из dumpsys package, APK (размер, ABI, хэш),
статического анализа (SDK/трекеры/разрешения) и компонентов.

Режим job пишет прогресс в WORK/appinfo.state.json, чтобы WebUI мог
показывать этапы и заполнять плашки по мере готовности.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import zipfile

from common import base_env, WORK, read_json, write_json
import static_analyze
import components

STATE = os.path.join(WORK, "appinfo.state.json")
TOKEN = os.path.join(WORK, "appinfo.token")

DANGEROUS = {
    "READ_SMS": "чтение SMS", "SEND_SMS": "отправка SMS",
    "RECEIVE_SMS": "приём SMS", "READ_CONTACTS": "контакты",
    "WRITE_CONTACTS": "изменение контактов", "READ_CALL_LOG": "журнал звонков",
    "WRITE_CALL_LOG": "изменение журнала звонков", "CALL_PHONE": "звонки",
    "READ_PHONE_STATE": "состояние телефона", "READ_PHONE_NUMBERS": "номер телефона",
    "ACCESS_FINE_LOCATION": "точная геолокация", "ACCESS_COARSE_LOCATION": "геолокация",
    "ACCESS_BACKGROUND_LOCATION": "геолокация в фоне", "CAMERA": "камера",
    "RECORD_AUDIO": "микрофон", "BODY_SENSORS": "датчики тела",
    "READ_EXTERNAL_STORAGE": "чтение файлов", "WRITE_EXTERNAL_STORAGE": "запись файлов",
    "MANAGE_EXTERNAL_STORAGE": "доступ ко всем файлам",
    "READ_MEDIA_IMAGES": "доступ к фото", "READ_MEDIA_VIDEO": "доступ к видео",
    "READ_MEDIA_AUDIO": "доступ к аудио", "POST_NOTIFICATIONS": "уведомления",
    "SYSTEM_ALERT_WINDOW": "окна поверх других приложений",
    "REQUEST_INSTALL_PACKAGES": "установка приложений",
    "QUERY_ALL_PACKAGES": "список всех приложений",
    "PACKAGE_USAGE_STATS": "статистика использования",
    "BIND_ACCESSIBILITY_SERVICE": "специальные возможности",
}


def _run(args, timeout=60):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                           env=base_env())
        return (p.stdout or "") + (p.stderr or "")
    except Exception as e:
        return str(e)


def _pick(text, pattern, default=""):
    m = re.search(pattern, text)
    return (m.group(1).strip() if m else default)


def _sha256(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""


def _apk_meta(paths):
    size = 0
    abis = set()
    for p in paths:
        try:
            size += os.path.getsize(p)
        except OSError:
            pass
        try:
            with zipfile.ZipFile(p) as z:
                for name in z.namelist():
                    m = re.match(r"^lib/([^/]+)/", name)
                    if m:
                        abis.add(m.group(1))
        except Exception:
            pass
    return size, sorted(abis)


def _app_record(pkg, uid):
    data = read_json(os.path.join(WORK, "apps.json"), {})
    if isinstance(data, dict):
        data = data.get("apps", [])
    if isinstance(data, list):
        for a in data:
            if isinstance(a, dict) and a.get("pkg") == pkg:
                return a
            if isinstance(a, dict) and uid and str(a.get("uid")) == str(uid):
                return a
    return {}


def _net_stats(uid):
    data = read_json(os.path.join(WORK, "procs.json"), {})
    app = (data.get("apps") or {}).get(str(uid))
    if not app:
        return {"connections": 0, "hosts": 0, "last": 0}
    conns = app.get("conns") or {}
    return {"connections": sum(int(c.get("count", 0) or 0) for c in conns.values()),
            "hosts": len(conns), "last": app.get("last", 0)}


def _valid(pkg):
    return bool(re.match(r"^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)*$", str(pkg or "")))


def _risk(trackers, dangerous, exported, debuggable, native):
    score = 0
    score += min(40, len(trackers) * 5)
    score += min(25, len(dangerous) * 3)
    score += min(15, int(exported) * 2)
    if debuggable:
        score += 15
    if native:
        score += 3
    score = min(100, score)
    level = "низкий" if score < 30 else ("средний" if score < 60 else "высокий")
    return {"score": score, "level": level,
            "reasons": [
                "трекеров: %d" % len(trackers) if trackers else "",
                "опасных разрешений: %d" % len(dangerous) if dangerous else "",
                "экспортированных компонентов: %d" % exported if exported else "",
                "отладочная сборка" if debuggable else "",
            ]}


def quick(pkg):
    pkg = str(pkg or "").strip()
    dump = _run(["dumpsys", "package", pkg])
    meta = _app_record(pkg, "")
    uid = str(meta.get("uid", "") or "")
    if not uid:
        try:
            uid = str(os.stat("/data/data/" + pkg).st_uid)
        except Exception:
            uid = ""
    flags = _pick(dump, r"pkgFlags=\[([^\]]*)\]")
    return {
        "uid": uid,
        "label": meta.get("name") or pkg,
        "version": _pick(dump, r"versionName=([^\s]+)"),
        "version_code": _pick(dump, r"versionCode=(\d+)"),
        "min_sdk": _pick(dump, r"minSdk=(\d+)"),
        "target_sdk": _pick(dump, r"targetSdk=(\d+)"),
        "first_install": _pick(dump, r"firstInstallTime=([^\n]+)"),
        "last_update": _pick(dump, r"lastUpdateTime=([^\n]+)"),
        "data_dir": _pick(dump, r"dataDir=([^\n]+)"),
        "code_path": _pick(dump, r"codePath=([^\n]+)"),
        "installer": _pick(dump, r"installerPackageName=([^\n]+)"),
        "debuggable": ("DEBUGGABLE" in flags) or bool(re.search(r"flags=\[[^\]]*DEBUGGABLE", dump)),
        "allow_backup": "ALLOW_BACKUP" in flags,
        "network": _net_stats(uid),
    }


def static(pkg):
    st = static_analyze.analyze(pkg)
    paths = static_analyze.apk_paths(pkg)
    permissions = sorted(set(st.get("permissions") or []))
    dangerous = []
    for p in permissions:
        short = p.rsplit(".", 1)[-1]
        if short in DANGEROUS:
            dangerous.append({"permission": short, "label": DANGEROUS[short]})
    size, abis = _apk_meta(paths)
    sha = _sha256(paths[0]) if paths else ""
    trackers = sorted(set(st.get("trackers") or []))
    return {
        "label": st.get("label") or "",
        "version": st.get("version") or "",
        "permissions": permissions,
        "dangerous": dangerous,
        "trackers": trackers,
        "apk": {"split_count": len(paths), "size": size, "abis": abis, "sha256": sha},
        "risk": _risk(trackers, dangerous, 0, False, False),
        "error": st.get("error"),
    }


def comps(pkg):
    comp = components.list_components(pkg)
    cs = comp.get("components") or []
    running = [c for c in cs if c.get("running")]
    exported = [c for c in cs if c.get("exported")]
    trackers_comp = [c for c in cs if c.get("tracker")]
    return {
        "components": {
            "total": len(cs),
            "trackers": len(trackers_comp),
            "exported": len(exported),
            "running": [{"type": c["type"], "short": c["short"],
                         "component": c["component"], "tracker": c.get("tracker", "")}
                        for c in running][:40],
            "exported_list": [{"type": c["type"], "short": c["short"],
                               "component": c["component"]} for c in exported][:40],
            "process_running": comp.get("process_running", False),
        },
        "_exported_count": len(exported),
        "_trackers_comp": [c.get("tracker") for c in trackers_comp if c.get("tracker")],
    }


def analyze(pkg):
    pkg = str(pkg or "").strip()
    if not _valid(pkg):
        return {"ok": False, "error": "неверный пакет"}
    q = quick(pkg)
    s = static(pkg)
    c = comps(pkg)
    trackers = sorted(set((s.get("trackers") or []) + (c.get("_trackers_comp") or [])))
    risk = _risk(trackers, s.get("dangerous") or [], c.get("_exported_count") or 0,
                 q.get("debuggable"), bool(s.get("apk", {}).get("abis")))
    data = {"ok": True, "pkg": pkg}
    data.update(q)
    data.update({k: v for k, v in s.items() if k != "risk"})
    data["trackers"] = trackers
    data["network"] = _net_stats(q.get("uid"))
    data["components"] = c.get("components")
    data["risk"] = risk
    return data


def _token_ok(token):
    if not token:
        return True
    try:
        with open(TOKEN, "r") as f:
            return f.read().strip() == token
    except Exception:
        return False


def _publish(token, payload):
    if not _token_ok(token):
        return False
    payload["token"] = token
    write_json(STATE, payload)
    return True


def job(pkg, token=""):
    import time
    pkg = str(pkg or "").strip()
    started = time.time()
    try:
        with open(TOKEN, "w") as f:
            f.write(str(token))
    except Exception:
        pass

    def base(stage, step, total, percent, data):
        elapsed = time.time() - started
        eta = None
        if percent > 0 and percent < 100:
            eta = round(elapsed * (100 - percent) / percent, 1)
        return {"ok": True, "pkg": pkg, "done": False, "stage": stage,
                "done_steps": step, "total_steps": total,
                "percent": percent, "elapsed": round(elapsed, 1), "eta": eta,
                "data": data}

    if not _valid(pkg):
        _publish(token, {"ok": False, "pkg": pkg, "done": True,
                         "error": "неверный пакет", "percent": 100})
        return
    data = {"ok": True, "pkg": pkg}
    _publish(token, base("Идентификация", 0, 3, 5, data))
    q = quick(pkg)
    data.update(q)
    _publish(token, base("Статический анализ APK", 1, 3, 33, data))
    s = static(pkg)
    data.update({k: v for k, v in s.items() if k != "risk"})
    _publish(token, base("Компоненты и dumpsys", 2, 3, 66, data))
    c = comps(pkg)
    data["components"] = c.get("components")
    trackers = sorted(set((data.get("trackers") or []) + (c.get("_trackers_comp") or [])))
    data["trackers"] = trackers
    data["network"] = _net_stats(q.get("uid"))
    data["risk"] = _risk(trackers, data.get("dangerous") or [],
                         c.get("_exported_count") or 0,
                         q.get("debuggable"),
                         bool(data.get("apk", {}).get("abis")))
    _publish(token, {"ok": True, "pkg": pkg, "done": True, "stage": "Готово",
                     "done_steps": 3, "total_steps": 3, "percent": 100,
                     "elapsed": round(time.time() - started, 1), "eta": 0,
                     "data": data})


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "job":
        job(sys.argv[2] if len(sys.argv) > 2 else "",
            sys.argv[3] if len(sys.argv) > 3 else "")
        return
    pkg = sys.argv[1] if len(sys.argv) > 1 else ""
    print(json.dumps(analyze(pkg), ensure_ascii=False))


if __name__ == "__main__":
    main()
