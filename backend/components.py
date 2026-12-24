import subprocess
import sys
import json
import re

from common import base_env, termux_env, log_action

COMPONENT_TAGS = ("activity", "service", "receiver", "provider")

# Категории трекерных SDK (по имени класса компонента).
TRACKER_CATEGORIES = [
    ("Реклама", [
        "ads", "ad", "advert", "advertising", "admob", "doubleclick",
        "applovin", "unityads", "ironsource", "vungle", "chartboost",
        "mopub", "inmobi", "pangle", "bytedance", "startapp", "adcolony",
        "tapjoy", "smaato", "fyber", "mintegral", "appodeal",
    ]),
    ("Аналитика", [
        "analytics", "measurement", "firebase", "crashlytics", "mixpanel",
        "amplitude", "segment", "appsflyer", "adjust", "branch", "kochava",
        "matomo", "countly", "flurry", "sentry", "bugsnag", "newrelic",
        "datadog", "umeng", "appmetrica", "metrica",
    ]),
    ("Push", [
        "onesignal", "pushwoosh", "airship", "urbanairship", "gcm", "fcm",
    ]),
]


def _run(args, timeout=90, env=None):
    try:
        p = subprocess.run(args, capture_output=True, text=True,
                           timeout=timeout, env=env or base_env())
        return p.stdout or ""
    except Exception:
        return ""


def _apk_paths(pkg):
    out = _run(["pm", "path", pkg])
    paths = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("package:"):
            paths.append(line[len("package:"):])
    return paths


ATTR_RE = re.compile(r':([A-Za-z_]+)(?:\(0x[0-9a-fA-F]+\))?=(?:"([^"]*)"|([^\s]+))')


def _parse_manifest(pkg, apk):
    try:
        p = subprocess.run(
            ["aapt2", "dump", "xmltree", "--file", "AndroidManifest.xml", apk],
            capture_output=True, text=True, timeout=60, env=termux_env(),
        )
    except Exception:
        return []
    if p.returncode != 0:
        return []
    lines = p.stdout.splitlines()
    comps = []
    cur = None
    cur_indent = 0
    for line in lines:
        if not line.strip():
            continue
        ind = len(line) - len(line.lstrip())
        st = line.strip()
        if st.startswith("E: "):
            tag = st[3:].split()[0]
            if cur is not None and ind <= cur_indent:
                comps.append(cur)
                cur = None
            if tag in COMPONENT_TAGS:
                cur = {"type": tag, "name": None, "exported": None, "enabled": True}
                cur_indent = ind
        elif st.startswith("A: ") and cur is not None and ind == cur_indent + 2:
            m = ATTR_RE.search(st[3:])
            if not m:
                continue
            key = m.group(1)
            val = m.group(2) if m.group(2) is not None else m.group(3)
            if key == "name":
                cur["name"] = val
            elif key == "exported":
                cur["exported"] = (val == "true")
            elif key == "enabled":
                cur["enabled"] = (val == "true")
    if cur is not None:
        comps.append(cur)

    result = []
    for c in comps:
        nm = c.get("name")
        if not nm:
            continue
        if nm.startswith("."):
            full = pkg + nm
        elif "." not in nm:
            full = pkg + "." + nm
        else:
            full = nm
        result.append({
            "type": c["type"],
            "class": full,
            "exported": bool(c.get("exported")),
            "enabled": bool(c.get("enabled", True)),
        })
    return result


def _disabled_classes(pkg):
    dump = _run(["dumpsys", "package", pkg])
    classes = set()
    lines = dump.splitlines()
    for i, ln in enumerate(lines):
        if ln.strip() == "disabledComponents:":
            base = len(ln) - len(ln.lstrip())
            for ln2 in lines[i + 1:]:
                if not ln2.strip():
                    continue
                if (len(ln2) - len(ln2.lstrip())) <= base:
                    break
                entry = ln2.strip()
                if "/" in entry:
                    entry = entry.split("/", 1)[1]
                if entry.startswith("."):
                    entry = pkg + entry
                classes.add(entry)
            break
    return classes


def _tokens(cls):
    toks = []
    for part in re.split(r"[^A-Za-z0-9]+", cls):
        for t in re.findall(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+", part):
            toks.append(t.lower())
    return toks


def _tracker_category(cls):
    toks = set(_tokens(cls))
    if toks & {"block", "blocking", "blocker", "adblock", "antitracking"}:
        return ""
    for cat, words in TRACKER_CATEGORIES:
        for w in words:
            if w in toks:
                return cat
    return ""


def list_components(pkg):
    if not pkg or not re.match(r"^[A-Za-z0-9_.]+$", pkg):
        return {"pkg": pkg, "components": [], "error": "неверный пакет"}

    seen = {}
    for apk in _apk_paths(pkg):
        for c in _parse_manifest(pkg, apk):
            key = (c["type"], c["class"])
            if key not in seen:
                seen[key] = c

    disabled = _disabled_classes(pkg)
    if not seen:
        # Резервный путь, если манифест недоступен: таблицы резолвера dumpsys.
        dump = _run(["dumpsys", "package", pkg])
        sections = {
            "Activity Resolver Table": "activity",
            "Service Resolver Table": "service",
            "Receiver Resolver Table": "receiver",
            "Provider Resolver Table": "provider",
        }
        comp_re = re.compile(r'([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+/[\w.$]+)')
        section = None
        for line in dump.splitlines():
            st = line.strip()
            for k, v in sections.items():
                if st.startswith(k):
                    section = v
            if section and pkg in line:
                m = comp_re.search(line)
                if m:
                    comp = m.group(1)
                    if comp.split("/")[0] == pkg:
                        cls = comp.split("/", 1)[1]
                        if cls.startswith("."):
                            cls = pkg + cls
                        seen.setdefault((section, cls), {
                            "type": section, "class": cls,
                            "exported": True, "enabled": cls not in disabled,
                        })

    services_dump = _run(["dumpsys", "activity", "services", pkg])
    providers_dump = _run(["dumpsys", "activity", "providers", pkg])
    activities_dump = _run(["dumpsys", "activity", "activities", pkg])
    ps_out = _run(["ps", "-A", "-o", "NAME"])
    has_process = pkg in ps_out

    components = []
    for (ctype, cls), c in seen.items():
        short = cls.rsplit(".", 1)[-1]
        disabled_flag = (cls in disabled) or (short in disabled)
        enabled = bool(c.get("enabled", True)) and not disabled_flag
        if ctype == "service":
            running = short in services_dump
        elif ctype == "provider":
            running = short in providers_dump
        elif ctype == "activity":
            running = short in activities_dump
        else:
            running = False
        components.append({
            "type": ctype,
            "component": pkg + "/" + cls,
            "short": short,
            "exported": bool(c.get("exported")),
            "enabled": enabled,
            "running": running,
            "tracker": _tracker_category(cls),
        })

    order = {"service": 0, "receiver": 1, "activity": 2, "provider": 3}
    components.sort(key=lambda x: (
        0 if x["tracker"] else 1,
        order.get(x["type"], 9),
        0 if x["enabled"] else 1,
        x["component"],
    ))

    return {
        "pkg": pkg,
        "components": components,
        "process_running": has_process,
        "counts": {
            "total": len(components),
            "disabled": sum(1 for c in components if not c["enabled"]),
            "trackers": sum(1 for c in components if c["tracker"]),
        },
    }


if __name__ == "__main__":
    pkg = sys.argv[1] if len(sys.argv) > 1 else ""
    print(json.dumps(list_components(pkg), ensure_ascii=False))
