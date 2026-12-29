import os
import re
import json
import stat
import time
import tempfile
import ipaddress

WORK = "/data/appnet.guard"
RUNTIME_MODE = 0o700
STATE = os.path.join(WORK, "state.json")
APPSCACHE = os.path.join(WORK, "apps.json")
RULES = os.path.join(WORK, "rules.json")
SELECTION = os.path.join(WORK, "selection.json")
REPORT = os.path.join(WORK, "report.json")
LOG = os.path.join(WORK, "actions.log")
ENABLED = os.path.join(WORK, "enabled")


def is_enabled():
    try:
        with open(ENABLED, "r") as f:
            return f.read().strip() != "0"
    except Exception:
        return True


def set_enabled(v):
    ensure_dir()
    atomic_write(ENABLED, "1" if v else "0")


def ensure_dir():
    """Каталог runtime только для root и не может быть симлинком."""
    os.makedirs(WORK, exist_ok=True)
    st = os.lstat(WORK)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise OSError("unsafe runtime dir: %s" % WORK)
    try:
        os.chmod(WORK, RUNTIME_MODE)
    except OSError:
        pass


def open_safe(path, flags, mode=0o600):
    """open() для файлов от root: без симлинков, только обычный файл, права 600."""
    ensure_dir()
    fd = os.open(path, flags | os.O_NOFOLLOW, mode)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a regular file: %s" % path)
        try:
            os.fchmod(fd, mode)
        except OSError:
            pass
    except Exception:
        os.close(fd)
        raise
    return fd


def write_text(path, text, append=False):
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_TRUNC)
    fd = open_safe(path, flags)
    try:
        os.write(fd, text.encode())
    finally:
        os.close(fd)


def valid_uid(value):
    s = str(value if value is not None else "").strip()
    if not s.isdigit():
        return None
    n = int(s)
    if n < 10000 or n > 999999:
        return None
    return s


_PKG_RE = re.compile(r"^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)*$")
_SOURCE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,31}$")


def valid_source(value):
    """Нормализованный идентификатор владельца правила (например, hwcompanion)."""
    if value is None:
        return None
    s = str(value).strip().lower()
    if not s or not _SOURCE_RE.match(s):
        return None
    return s



def valid_host(value, allow_wildcard=True):
    """Возвращает нормализованный DNS-хост или None."""
    h = str(value if value is not None else "").strip().lower().rstrip(".")
    if allow_wildcard and h.startswith("*."):
        h = h[2:]
    if not h or len(h) > 253 or "*" in h:
        return None
    for label in h.split("."):
        if not label or len(label) > 63:
            return None
        if not re.match(r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$", label):
            return None
    return h


def valid_cidr(value):
    s = str(value if value is not None else "").strip()
    if not s:
        return None
    try:
        ipaddress.ip_network(s, strict=False)
    except Exception:
        return None
    return s


def valid_component(value):
    s = str(value if value is not None else "").strip()
    if len(s) > 400 or s.count("/") != 1:
        return None
    pkg, cls = s.split("/")
    if not _PKG_RE.match(pkg):
        return None
    if not re.match(r"^[A-Za-z0-9_.$]+$", cls):
        return None
    return s


def as_list(value):
    return value if isinstance(value, list) else []


def atomic_write(path, text):
    ensure_dir()
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp_")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def read_json(path, default):
    try:
        with open(path, "r") as f:
            return json.load(f)
    except Exception:
        return default


def write_json(path, obj):
    atomic_write(path, json.dumps(obj, ensure_ascii=False, indent=2))


def set_state(status, progress=0, message="", extra=None):
    st = {
        "status": status,
        "progress": int(progress),
        "message": message,
        "ts": time.time(),
    }
    if extra:
        st.update(extra)
    write_json(STATE, st)


SYSTEM_PATH = "/system/bin:/system/xbin:/data/adb/ksu/bin"
TERMUX_BIN = "/data/data/com.termux/files/usr/bin"
TERMUX_LIB = "/data/data/com.termux/files/usr/lib"


def base_env():
    """Окружение для системных утилит (tcpdump, ss, pm, iptables)."""
    env = {k: v for k, v in os.environ.items()
           if k not in ("LD_LIBRARY_PATH", "PYTHONPATH", "PYTHONHOME")}
    env["PATH"] = SYSTEM_PATH
    return env


def termux_env():
    """Окружение для бинарников Termux (aapt2 и т.п.)."""
    env = base_env()
    env["PATH"] = TERMUX_BIN + ":" + SYSTEM_PATH
    env["LD_LIBRARY_PATH"] = TERMUX_LIB
    return env


def log_action(text):
    ensure_dir()
    try:
        write_text(LOG, "%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), text),
                   append=True)
    except Exception:
        pass
