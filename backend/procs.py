import os
import re
import sys
import json
import time
import base64
import subprocess
import zipfile
import socket
from concurrent.futures import ThreadPoolExecutor

from common import WORK, base_env, termux_env, read_json, write_json, log_action, is_enabled
from analyze import norm_ip, is_ignored, classify
import hunt

STATE = os.path.join(WORK, "procs.json")
ICONS = os.path.join(WORK, "icons")
SHOTS = os.path.join(WORK, "shots")
APPS = os.path.join(WORK, "apps.json")
SNAP_DIR = "/data/system_ce/0/snapshots"
PTR = os.path.join(WORK, "ptr.json")
LABELS = os.path.join(WORK, "labels.json")
HUNTER_DIR = "/data/data/io.appnet.guard.hunter"
HUNTER_ICONS = os.path.join(HUNTER_DIR, "files", "icons")


def _run(args, timeout=20, env=None):
    try:
        p = subprocess.run(args, capture_output=True, text=True,
                           timeout=timeout, env=env or base_env())
        return p.returncode, (p.stdout or ""), (p.stderr or "")
    except Exception as e:
        return -1, "", str(e)


def _is_ip(v):
    try:
        socket.inet_pton(socket.AF_INET, v)
        return True
    except Exception:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, v)
        return True
    except Exception:
        return False


def _pid_uid(pid):
    try:
        with open("/proc/%d/status" % int(pid), "r") as f:
            for line in f:
                if line.startswith("Uid:"):
                    return line.split()[1]
    except Exception:
        pass
    return None


def _apps_map():
    out = {}
    data = read_json(APPS, {})
    if isinstance(data, dict):
        data = data.get("apps", [])
    if not isinstance(data, list):
        return out
    for a in data:
        if not isinstance(a, dict):
            continue
        uid = str(a.get("uid", ""))
        if uid:
            out[uid] = a
    return out


def _ip_hosts():
    out = {}
    try:
        data = hunt.recent(300)
    except Exception:
        return out
    for e in data.get("hosts", []):
        for ip in e.get("ips", []):
            ip = norm_ip(ip)
            if ip and not is_ignored(ip):
                out.setdefault(ip, e)
    return out


def _v4pref(ips):
    v4 = [x for x in ips if ":" not in x]
    return v4 if v4 else ips


def _resolve_ptr(ip, cache, budget):
    if ip in cache:
        return cache[ip]
    if budget[0] <= 0:
        return ""
    budget[0] -= 1
    name = ""
    try:
        with ThreadPoolExecutor(max_workers=1) as ex:
            fut = ex.submit(socket.gethostbyaddr, ip)
            name = fut.result(timeout=1.2)[0] or ""
    except Exception:
        name = ""
    cache[ip] = name
    return name


def _ss_rows():
    code, out, _ = _run(["ss", "-tunap"])
    if code != 0:
        return []
    rows = []
    for line in out.splitlines():
        if not line.strip() or line.startswith("Netid"):
            continue
        parts = line.split()
        if len(parts) < 6:
            continue
        proto = parts[0]
        state = parts[1]
        if state == "LISTEN":
            continue
        peer = parts[5]
        m = re.search(r"pid=(\d+)", line)
        if not m:
            continue
        pid = m.group(1)
        uid = _pid_uid(pid)
        if not uid or not uid.isdigit() or int(uid) < 10000:
            continue
        ip = None
        if peer not in ("*:*", "0.0.0.0:*", "[::]:*"):
            ip = norm_ip(peer.rsplit(":", 1)[0].strip("[]"))
            if is_ignored(ip):
                ip = None
        rows.append({"uid": uid, "ip": ip, "proto": proto, "state": state})
    return rows


def _public(data):
    out = []
    now = time.time()
    for uid, a in (data.get("apps") or {}).items():
        conns = sorted((a.get("conns") or {}).values(),
                       key=lambda x: x.get("first", 0))
        for c in conns:
            c["ips"] = _v4pref(c.get("ips", []))
        out.append({
            "uid": uid,
            "pkg": a.get("pkg", ""),
            "name": a.get("name", ""),
            "first": a.get("first", 0),
            "last": a.get("last", 0),
            "active": (now - a.get("last", 0)) < 10,
            "conns": conns[:80],
            "count": len(conns),
        })
    out.sort(key=lambda x: x.get("last", 0), reverse=True)
    meta = data.get("meta") or {}
    return {
        "ok": True,
        "apps": out,
        "counts": {
            "apps": len(out),
            "conns": sum(len(a.get("conns", [])) for a in out),
        },
        "running": bool(hunt.is_running()),
        "scanning": bool(data.get("scanning")),
        "meta": meta,
    }


def snapshot(progress=False):
    if not hunt.is_running() and is_enabled():
        hunt.start()
    data = {"apps": {}}
    data["scanning"] = True
    data["meta"] = {"scanned": 0, "ptr_new": 0, "ptr_cached": 0,
                    "stage": "scan", "cancelled": False}
    if progress:
        write_json(STATE, data)

    apps = _apps_map()
    ip_hosts = _ip_hosts()
    rows = _ss_rows()
    ptr_cache = read_json(PTR, {})
    ptr_budget = [6]
    ptr_new = 0
    scanned = 0
    cancelled = False
    now = time.time()
    stop_file = os.path.join(WORK, "scan.stop")
    total = len(rows)

    for row in rows:
        if os.path.exists(stop_file):
            cancelled = True
            break
        scanned += 1
        uid = row["uid"]
        app = apps.get(uid)
        if not app:
            if progress and scanned % 3 == 0:
                data["meta"] = {"scanned": scanned, "total": total, "ptr_new": ptr_new,
                                "ptr_cached": len(ptr_cache), "stage": "scan",
                                "cancelled": False}
                write_json(STATE, data)
            continue
        pkg = app.get("pkg", "")
        label = _label(pkg) if pkg else ""
        a = data["apps"].get(uid)
        if not a:
            a = {
                "uid": uid,
                "pkg": pkg,
                "name": label or app.get("name", ""),
                "first": now,
                "last": now,
                "conns": {},
            }
            data["apps"][uid] = a
        a["last"] = max(a.get("last", 0), now)
        a["pkg"] = pkg or a.get("pkg", "")
        if label:
            a["name"] = label
        ip = row.get("ip")
        if not ip:
            continue
        h = ip_hosts.get(ip)
        if h:
            host = h.get("host")
            ips = h.get("ips", [])
            protocols = h.get("protocols", [])
            if not _is_ip(host or ""):
                rec, reason = classify(host)
            else:
                rec, reason = ("Неизвестный хост",
                               "Сайт не опознан. После блокировки проверьте, работает ли приложение.")
            first = h.get("first", now)
            last = h.get("last", now)
            count = h.get("count", 1)
        else:
            ptr = _resolve_ptr(ip, ptr_cache, ptr_budget)
            if os.path.exists(stop_file):
                cancelled = True
                break
            if ptr:
                host = ptr
                rec, reason = classify(ptr)
                reason = "Имя получено обратным DNS. " + reason
                ptr_new += 1
            else:
                host = ip
                rec = "Неизвестный хост"
                reason = "Сайт не опознан. После блокировки проверьте, работает ли приложение."
            ips = [ip]
            protocols = ["TCP" if row["proto"] == "tcp" else "UDP"]
            first = now
            last = now
            count = 1
        c = a["conns"].get(host)
        if not c:
            c = {
                "host": host,
                "ips": [],
                "protocols": [],
                "states": [],
                "count": 0,
                "first": first,
                "last": now,
                "recommendation": rec,
                "reason": reason,
            }
            a["conns"][host] = c
        for x in ips:
            if x not in c["ips"]:
                c["ips"].append(x)
        for x in protocols:
            if x not in c["protocols"]:
                c["protocols"].append(x)
        state = str(row.get("state") or "").upper()
        if state and state not in c.setdefault("states", []):
            c["states"].append(state)
        c["count"] = max(c.get("count", 0), count)
        c["first"] = min(c.get("first", now), first)
        c["last"] = max(c.get("last", 0), last or now)
        c["recommendation"] = rec
        c["reason"] = reason
        if progress and scanned % 3 == 0:
            data["meta"] = {"scanned": scanned, "total": total, "ptr_new": ptr_new,
                            "ptr_cached": len(ptr_cache), "stage": "scan",
                            "cancelled": False}
            write_json(STATE, data)

    data["scanning"] = False
    data["meta"] = {"scanned": scanned, "total": total, "ptr_new": ptr_new,
                    "ptr_cached": len(ptr_cache),
                    "stage": "cancelled" if cancelled else "done",
                    "cancelled": cancelled}
    write_json(STATE, data)
    write_json(PTR, ptr_cache)
    try:
        if os.path.exists(stop_file):
            os.remove(stop_file)
    except Exception:
        pass
    return _public(data)


def state():
    return _public(read_json(STATE, {"apps": {}}))


def scan():
    try:
        stop = os.path.join(WORK, "scan.stop")
        if os.path.exists(stop):
            os.remove(stop)
    except Exception:
        pass
    return snapshot(progress=True)


def cancel_scan():
    try:
        with open(os.path.join(WORK, "scan.stop"), "w") as f:
            f.write("1")
    except Exception:
        pass
    return {"ok": True}


def status():
    data = read_json(STATE, {"apps": {}})
    apps = data.get("apps", {})
    return {"ok": True, "apps": len(apps),
            "conns": sum(len((a.get("conns") or {})) for a in apps.values()),
            "running": bool(hunt.is_running())}


def clear():
    write_json(STATE, {"apps": {}})
    log_action("procs clear")
    return {"ok": True}


def _apk_path(pkg):
    code, out, _ = _run(["pm", "path", pkg])
    if code != 0:
        return None
    for line in out.splitlines():
        if line.startswith("package:"):
            apk = line[len("package:"):].strip()
            if os.path.exists(apk):
                return apk
    return None


def _badging(apk):
    code, bad, _ = _run(["aapt2", "dump", "badging", apk],
                        timeout=30, env=termux_env())
    return bad if code == 0 else ""


def _label(pkg):
    cache = read_json(LABELS, {})
    if pkg in cache:
        return cache[pkg]
    apk = _apk_path(pkg)
    label = ""
    if apk:
        bad = _badging(apk)
        for key in ("application-label-ru:", "application-label:"):
            m = re.search(key + r"'([^']*)'", bad)
            if m and m.group(1).strip():
                label = m.group(1).strip()
                break
    cache[pkg] = label
    write_json(LABELS, cache)
    return label


def _hunter_icon(pkg):
    """Иконка, отрисованная Android в companion-APK (адаптивные/векторные)."""
    if not os.path.isdir(HUNTER_DIR):
        return ""
    path = os.path.join(HUNTER_ICONS, pkg + ".png")
    if not (os.path.exists(path) and os.path.getsize(path) > 0):
        _run(["am", "broadcast", "--include-stopped-packages", "--user", "0",
              "-n", "io.appnet.guard.hunter/.IconReceiver", "--es", "pkg", pkg],
             timeout=10)
        for _ in range(20):
            if os.path.exists(path) and os.path.getsize(path) > 0:
                break
            time.sleep(0.1)
    try:
        if os.path.exists(path) and os.path.getsize(path) > 0:
            with open(path, "rb") as f:
                data = f.read()
            uri = "data:image/png;base64," + base64.b64encode(data).decode("ascii")
            os.makedirs(ICONS, exist_ok=True)
            cache = os.path.join(ICONS, pkg + ".b64")
            with open(cache, "w") as f:
                f.write(uri)
            return uri
    except Exception:
        pass
    return ""


def _icon(pkg):
    try:
        os.makedirs(ICONS, exist_ok=True)
        cache = os.path.join(ICONS, pkg + ".b64")
        if os.path.exists(cache):
            with open(cache, "r") as f:
                return f.read().strip()
        uri = _hunter_icon(pkg)
        if uri:
            return uri
        apk = _apk_path(pkg)
        if not apk:
            return ""
        bad = _badging(apk)
        icons = re.findall(r"application-icon-\d+:'([^']+)'", bad)
        icon_path = None
        for p in icons:
            if p.lower().endswith((".png", ".webp", ".jpg", ".jpeg")):
                icon_path = p
                break
        if not icon_path:
            try:
                with zipfile.ZipFile(apk, "r") as z:
                    names = [n for n in z.namelist()
                             if re.search(r"res/(mipmap|drawable)[^/]*/[^/]+\.(png|webp)$", n)
                             and "ic_launcher" in n]
                    if not names:
                        names = [n for n in z.namelist()
                                 if re.search(r"res/(mipmap|drawable)[^/]*/[^/]+\.(png|webp)$", n)]
                    if names:
                        names.sort(key=lambda n: (("xxxhdpi" in n), ("xxhdpi" in n),
                                                  ("xhdpi" in n), len(n)), reverse=True)
                        icon_path = names[0]
            except Exception:
                pass
        if not icon_path:
            return ""
        try:
            with zipfile.ZipFile(apk, "r") as z:
                data = z.read(icon_path)
        except Exception:
            return ""
        mime = "image/png"
        low = icon_path.lower()
        if low.endswith(".webp"):
            mime = "image/webp"
        elif low.endswith((".jpg", ".jpeg")):
            mime = "image/jpeg"
        uri = "data:%s;base64,%s" % (mime, base64.b64encode(data).decode("ascii"))
        with open(cache, "w") as f:
            f.write(uri)
        return uri
    except Exception:
        return ""


def _task_map():
    code, out, _ = _run(["dumpsys", "activity", "recents"])
    if code != 0:
        return {}
    m = {}
    for line in out.splitlines():
        if "Task{" not in line or "Recent #" not in line:
            continue
        t = re.search(r"#(\d+)", line)
        if not t:
            continue
        task = t.group(1)
        p = re.search(r"A=\d+:(com\.[A-Za-z0-9_.]+|[A-Za-z0-9_.]+\.[A-Za-z0-9_.]+)", line)
        if not p:
            p = re.search(r"I=([A-Za-z0-9_.]+)/", line)
        if p:
            m.setdefault(p.group(1), task)
    return m


def _snapshot(pkg):
    try:
        os.makedirs(SHOTS, exist_ok=True)
        cache = os.path.join(SHOTS, pkg + ".b64")
        task = _task_map().get(pkg)
        if not task:
            return ""
        src = None
        for name in (task + "_reduced.jpg", task + ".jpg"):
            p = os.path.join(SNAP_DIR, name)
            if os.path.exists(p):
                src = p
                break
        if not src:
            return ""
        if os.path.exists(cache) and os.path.getmtime(cache) >= os.path.getmtime(src):
            with open(cache, "r") as f:
                return f.read().strip()
        with open(src, "rb") as f:
            data = f.read()
        uri = "data:image/jpeg;base64,%s" % base64.b64encode(data).decode("ascii")
        with open(cache, "w") as f:
            f.write(uri)
        return uri
    except Exception:
        return ""


def shot(pkg):
    pkg = (pkg or "").strip()
    if not pkg or len(pkg) > 255:
        return {"ok": False, "error": "неверный пакет"}
    return {"ok": True, "label": _label(pkg), "icon": _icon(pkg),
            "snapshot": _snapshot(pkg)}


def meta(pkgs):
    out = {}
    for pkg in pkgs:
        pkg = (pkg or "").strip()
        if not pkg or len(pkg) > 255:
            continue
        out[pkg] = {"label": _label(pkg), "icon": _icon(pkg)}
    return {"ok": True, "apps": out}


def killconn(host, ips):
    """Принудительно закрыть TCP/UDP-соединения к указанным адресам."""
    targets = []
    for ip in (ips or []):
        ip = str(ip or "").strip()
        if _is_ip(ip) and ip not in targets:
            targets.append(ip)
    host = str(host or "").strip()
    if _is_ip(host) and host not in targets:
        targets.append(host)
    if not targets:
        return {"ok": False, "error": "нет IP-адресов для разрыва"}
    lines = []
    closed = 0
    for ip in targets:
        for args in (["-K", "dst", ip], ["-K", "src", ip]):
            code, out, err = _run(["ss"] + args, timeout=10)
            text = ((out or "") + (err or "")).strip()
            if text:
                lines.append(text)
            if code == 0:
                closed += 1
    return {"ok": closed > 0, "closed": closed, "targets": targets,
            "output": "\n".join(lines)[:4000],
            "error": "" if closed else "ss -K не закрыл соединения"}


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "snapshot"
    if cmd == "shot":
        out = shot(sys.argv[2] if len(sys.argv) > 2 else "")
    elif cmd == "meta":
        out = meta(sys.argv[2:])
    elif cmd == "status":
        out = status()
    elif cmd == "state":
        out = state()
    elif cmd == "scan":
        out = scan()
    elif cmd == "cancel":
        out = cancel_scan()
    elif cmd == "clear":
        out = clear()
    elif cmd == "killconn":
        out = killconn(sys.argv[2] if len(sys.argv) > 2 else "",
                       (sys.argv[3].split(",") if len(sys.argv) > 3 else []))
    else:
        out = snapshot()
    print(json.dumps(out, ensure_ascii=False))
