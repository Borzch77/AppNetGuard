"""Сетевые инструменты для WebUI и охотника: ping, traceroute, DNS, whois, TLS.

Все аргументы проверяются. Вывод ограничен по размеру.
"""
import json
import os
import random
import re
import socket
import ssl
import struct
import subprocess
import sys
import time

from common import base_env, termux_env, valid_host, valid_uid, WORK, write_json

BUSYBOX = "/data/adb/ksu/bin/busybox"
OPENSSL = "/data/data/com.termux/files/usr/bin/openssl"
MAX_OUT = 12000


def _run(args, timeout=20, env=None, data=None):
    try:
        p = subprocess.run(args, input=data, capture_output=True, timeout=timeout,
                           env=env or base_env())
        out = (p.stdout or b"").decode("utf-8", "ignore")
        err = (p.stderr or b"").decode("utf-8", "ignore")
        return p.returncode, out, err
    except Exception as e:
        return -1, "", str(e)


def _trim(text, limit=MAX_OUT):
    text = (text or "").strip()
    if len(text) > limit:
        return text[:limit] + "\n… вывод обрезан"
    return text


def _tool(name):
    if os.path.exists(BUSYBOX):
        return [BUSYBOX, name]
    return [name]


def valid_target(value):
    v = str(value or "").strip()
    if not v:
        return None
    # IP-адрес или домен
    try:
        socket.inet_pton(socket.AF_INET, v)
        return v
    except Exception:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, v)
        return v
    except Exception:
        pass
    return valid_host(v, allow_wildcard=False)


def ping(host, count=4):
    host = valid_target(host)
    if not host:
        return {"ok": False, "error": "неверный адрес"}
    try:
        count = max(1, min(10, int(count)))
    except Exception:
        count = 4
    code, out, err = _run(_tool("ping") + ["-c", str(count), "-W", "2", host],
                          timeout=count * 3 + 5)
    text = _trim((out + "\n" + err).strip())
    return {"ok": code == 0 and bool(text), "tool": "ping", "host": host,
            "output": text or "Нет ответа"}


def trace(host):
    host = valid_target(host)
    if not host:
        return {"ok": False, "error": "неверный адрес"}
    code, out, err = _run(_tool("traceroute") + ["-n", "-m", "20", "-w", "2",
                                                 "-q", "1", host], timeout=55)
    text = _trim((out + "\n" + err).strip())
    return {"ok": code == 0 and bool(text), "tool": "traceroute", "host": host,
            "output": text or "Нет ответа"}


def whois(host):
    host = valid_target(host)
    if not host:
        return {"ok": False, "error": "неверный адрес"}
    code, out, err = _run(_tool("whois") + [host], timeout=25)
    text = _trim((out + "\n" + err).strip())
    return {"ok": bool(text), "tool": "whois", "host": host,
            "output": text or "Нет ответа"}


# ---------- DNS ----------
QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15,
          "TXT": 16, "AAAA": 28, "SRV": 33, "CAA": 257}
QTYPE_NAMES = {v: k for k, v in QTYPES.items()}


def _encode_name(name):
    out = b""
    for label in name.strip(".").split("."):
        b = label.encode("idna") if any(ord(ch) > 127 for ch in label) else label.encode()
        out += bytes([len(b)]) + b
    return out + b"\x00"


def _read_name(data, off, depth=0):
    if depth > 12:
        return "", off
    parts = []
    jumped = False
    start = off
    while off < len(data):
        ln = data[off]
        if ln == 0:
            off += 1
            return ".".join(parts), (start if jumped else off)
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(data):
                break
            ptr = ((ln & 0x3F) << 8) | data[off + 1]
            if not jumped:
                start = off + 2
            jumped = True
            sub, _ = _read_name(data, ptr, depth + 1)
            if sub:
                parts.append(sub)
            return ".".join(parts), start
        parts.append(data[off + 1:off + 1 + ln].decode("latin1", "ignore"))
        off += 1 + ln
    return ".".join(parts), off


def _rdtype(data, off, rdlen, rtype):
    rd = data[off:off + rdlen]
    try:
        if rtype == 1 and rdlen == 4:
            return socket.inet_ntoa(rd)
        if rtype == 28 and rdlen == 16:
            return socket.inet_ntop(socket.AF_INET6, rd)
        if rtype in (2, 5, 12):
            name, _ = _read_name(data, off)
            return name
        if rtype == 15 and rdlen >= 3:
            pref = struct.unpack(">H", rd[:2])[0]
            name, _ = _read_name(data, off + 2)
            return "%d %s" % (pref, name)
        if rtype == 16:
            parts = []
            i = 0
            while i < len(rd):
                ln = rd[i]
                parts.append(rd[i + 1:i + 1 + ln].decode("utf-8", "replace"))
                i += 1 + ln
            return " ".join(parts)
        if rtype == 6:
            mname, off2 = _read_name(data, off)
            rname, off3 = _read_name(data, off2)
            if off3 + 20 <= len(data):
                serial, refresh, retry, expire, minttl = struct.unpack(">IIIII", data[off3:off3 + 20])
                return "%s %s %d %d %d %d %d" % (mname, rname, serial, refresh, retry, expire, minttl)
            return mname
        if rtype == 33 and rdlen >= 7:
            prio, weight, port = struct.unpack(">HHH", rd[:6])
            name, _ = _read_name(data, off + 6)
            return "%d %d %d %s" % (prio, weight, port, name)
        if rtype == 257:
            return rd.decode("latin1", "ignore")
    except Exception:
        pass
    return rd.hex()[:64]


def _dns_servers():
    servers = []

    def add(x):
        x = (x or "").strip()
        if x and x not in ("0.0.0.0", "::", "127.0.0.1") and x not in servers:
            servers.append(x)

    code, out, _ = _run(["getprop"], timeout=5)
    for line in out.splitlines():
        if "dns" in line.lower():
            m = re.search(r"\[([0-9a-fA-F:.]+)\]$", line)
            if m:
                add(m.group(1))
    for s in ("1.1.1.1", "8.8.8.8"):
        add(s)
    return servers


def _dns_query(server, name, qtype, timeout=3.0):
    qid = random.randint(1, 65535)
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    pkt = header + _encode_name(name) + struct.pack(">HH", qtype, 1)
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (server, 53))
        data, _ = s.recvfrom(4096)
    finally:
        s.close()
    if len(data) < 12:
        raise OSError("короткий ответ")
    rid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
    if rid != qid:
        raise OSError("не совпал идентификатор")
    rcode = flags & 0x0F
    if rcode not in (0, 3):
        raise OSError("код ответа DNS %d" % rcode)
    off = 12
    for _ in range(qd):
        _, off = _read_name(data, off)
        off += 4
    records = []
    sections = (("answer", an), ("authority", ns), ("additional", ar))
    for sec, cnt in sections:
        for _ in range(cnt):
            rname, off = _read_name(data, off)
            if off + 10 > len(data):
                break
            rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
            off += 10
            val = _rdtype(data, off, rdlen, rtype)
            off += rdlen
            records.append({"section": sec, "name": rname.rstrip("."),
                            "ttl": ttl, "type": QTYPE_NAMES.get(rtype, str(rtype)),
                            "value": val})
    return {"rcode": rcode, "records": records}


def _ptr_name(host):
    try:
        packed = socket.inet_pton(socket.AF_INET, host)
        return ".".join(str(b) for b in reversed(packed)) + ".in-addr.arpa"
    except Exception:
        pass
    try:
        packed = socket.inet_pton(socket.AF_INET6, host)
        nibbles = packed.hex()
        return ".".join(reversed(nibbles)) + ".ip6.arpa"
    except Exception:
        return None


def dns_lookup(host, qtype="A", server=""):
    host = valid_target(host)
    if not host:
        return {"ok": False, "error": "неверный адрес"}
    qtype = (qtype or "A").upper()
    if qtype == "ALL":
        types = ["A", "AAAA", "MX", "TXT", "NS"]
    elif qtype in QTYPES:
        types = [qtype]
    else:
        return {"ok": False, "error": "неверный тип записи"}
    name = host
    if types == ["PTR"] or (host and re.match(r"^[0-9a-fA-F:.]+$", host) and qtype == "PTR"):
        name = _ptr_name(host) or host
    servers = [server] if server else _dns_servers()
    results, errors = [], []
    used = None
    for qtype_one in types:
        qname = _ptr_name(host) if qtype_one == "PTR" else name
        got = None
        for srv in servers:
            try:
                got = _dns_query(srv, qname, QTYPES[qtype_one])
                used = srv
                break
            except Exception as e:
                errors.append("%s: %s" % (srv, e))
        if got is not None:
            results.append({"type": qtype_one, "rcode": got["rcode"],
                            "records": got["records"]})
    lines = []
    for block in results:
        if not block["records"]:
            lines.append("%s: нет записей (rcode %d)" % (block["type"], block["rcode"]))
        for r in block["records"]:
            lines.append("%s\t%d\tIN\t%s\t%s" % (r["name"] or host, r["ttl"],
                                                 r["type"], r["value"]))
    # системный резолвер как дополнительный источник
    if qtype in ("A", "AAAA", "ALL"):
        try:
            seen = set()
            for fam, _, _, _, sa in socket.getaddrinfo(host, None):
                ip = sa[0]
                if ip not in seen:
                    seen.add(ip)
                    lines.append("%s\t0\tIN\t%s\t%s" % (host, "AAAA" if ":" in ip else "A", ip))
        except Exception:
            pass
    text = "\n".join(lines).strip()
    return {"ok": bool(text), "tool": "dns", "host": host, "server": used or "",
            "output": _trim(text) or "Нет записей", "records": results,
            "errors": errors[-4:]}


# ---------- TLS ----------
def _tls_name(host):
    try:
        return host
    except Exception:
        return ""


def tls_info(host, port=443):
    host = valid_target(host)
    if not host:
        return {"ok": False, "error": "неверный адрес"}
    try:
        port = int(port)
    except Exception:
        port = 443
    ctx = ssl._create_unverified_context()
    raw = b""
    try:
        with socket.create_connection((host, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                ver = ss.version()
                cipher = ss.cipher()
                cert = ss.getpeercert(binary_form=True)
                raw = cert or b""
    except Exception as e:
        return {"ok": False, "error": "TLS: %s" % e}
    lines = ["Подключение: %s:%d" % (host, port),
             "Версия TLS: %s" % (ver or "?"),
             "Шифр: %s" % (cipher[0] if cipher else "?")]
    if raw:
        tmp = "/data/data/com.termux/files/usr/tmp/appnet_cert_%d.der" % os.getpid()
        try:
            with open(tmp, "wb") as f:
                f.write(raw)
            code, out, err = _run([OPENSSL, "x509", "-inform", "DER", "-in", tmp,
                                   "-noout", "-subject", "-issuer", "-dates", "-ext",
                                   "subjectAltName"], timeout=10, env=termux_env())
            lines.append(_trim(out or err, 3000))
        finally:
            try:
                os.remove(tmp)
            except OSError:
                pass
    lines.append("Примечание: сертификат не проверялся по цепочке доверия.")
    return {"ok": True, "tool": "tls", "host": host, "output": _trim("\n".join(lines))}


# ---------- активное приложение ----------
def foreground():
    pkg = ""
    code, out, _ = _run(["dumpsys", "activity", "activities"], timeout=15)
    for line in out.splitlines():
        if "topResumedActivity" in line or "mResumedActivity" in line:
            m = re.search(r"(?:u\d+\s+)?([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)/", line)
            if m:
                pkg = m.group(1)
                break
    if not pkg:
        code, out, _ = _run(["dumpsys", "window", "windows"], timeout=10)
        m = re.search(r"mCurrentFocus=.*?\s([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)/", out)
        if m:
            pkg = m.group(1)
    if not pkg:
        return {"ok": False, "error": "не удалось определить активное приложение"}
    uid = None
    try:
        st = os.stat("/data/data/" + pkg)
        uid = str(st.st_uid)
    except Exception:
        pass
    if not uid:
        code, out, _ = _run(["stat", "-c", "%u", "/data/data/" + pkg], timeout=5)
        if out.strip().isdigit():
            uid = out.strip()
    return {"ok": True, "pkg": pkg, "uid": valid_uid(uid) or uid or ""}


def _is_ip(v):
    v = str(v or "")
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


def stream(tool, target, qtype="A"):
    """Выполняет инструмент в фоне, построчно складывая вывод в WORK/tool.out.

    Статус (running/done, ошибка, готовый JSON для пакетов) — WORK/tool.json.
    """
    out_path = os.path.join(WORK, "tool.out")
    st_path = os.path.join(WORK, "tool.json")
    try:
        open(out_path, "w").close()
    except Exception:
        pass
    started = time.time()
    st = {"ok": True, "running": True, "done": False, "tool": tool,
          "target": target, "lines": 0, "started": started}

    def status(**kw):
        st.update(kw)
        st["elapsed"] = round(time.time() - started, 1)
        try:
            write_json(st_path, st)
        except Exception:
            pass

    def emit(line):
        try:
            with open(out_path, "a") as f:
                f.write(str(line) + "\n")
                f.flush()
        except Exception:
            pass
        st["lines"] = st.get("lines", 0) + 1

    status()
    target = str(target or "").strip()
    check = target.split(",")[0] if tool == "packets" else target
    if not valid_target(check):
        status(running=False, done=True, ok=False, error="неверный адрес")
        return
    try:
        if tool == "whois" and _is_ip(target):
            status(running=False, done=True, ok=False,
                   error="Whois доступен только для домена, не для IP")
            return
        if tool in ("ping", "trace", "whois"):
            cmd = {"ping": _tool("ping") + ["-c", "4", "-W", "2", target],
                   "trace": _tool("traceroute") + ["-n", "-m", "20", "-w", "2",
                                                   "-q", "1", target],
                   "whois": _tool("whois") + [target]}[tool]
            p = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True,
                                 bufsize=1, env=base_env())
            last = 0
            for line in p.stdout:
                emit(line.rstrip("\n"))
                if time.time() - last > 0.8:
                    status()
                    last = time.time()
            p.wait()
            status(running=False, done=True, ok=(p.returncode == 0),
                   error="" if p.returncode == 0 else "код " + str(p.returncode))
        elif tool == "dns":
            d = dns_lookup(target, qtype or "A")
            for line in (d.get("output") or "").splitlines():
                emit(line)
            status(running=False, done=True, ok=bool(d.get("ok")),
                   error=d.get("error") or "", records=d.get("records") or [])
        elif tool == "tls":
            d = tls_info(target, 443)
            for line in (d.get("output") or d.get("error") or "").splitlines():
                emit(line)
            status(running=False, done=True, ok=bool(d.get("ok")),
                   error=d.get("error") or "")
        elif tool == "packets":
            import packets
            ips = [x for x in str(target).split(",") if x]
            d = packets.inspect(ips[0] if ips else target, ips[1:], 180)
            status(running=False, done=True, ok=bool(d.get("ok")),
                   error=d.get("error") or "", packets=d)
        else:
            status(running=False, done=True, ok=False, error="неизвестный инструмент")
    except Exception as e:
        status(running=False, done=True, ok=False, error=str(e))


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "stream":
        stream(sys.argv[2] if len(sys.argv) > 2 else "",
               sys.argv[3] if len(sys.argv) > 3 else "",
               sys.argv[4] if len(sys.argv) > 4 else "A")
        return
    if cmd == "ping":
        res = ping(sys.argv[2] if len(sys.argv) > 2 else "",
                   sys.argv[3] if len(sys.argv) > 3 else 4)
    elif cmd == "trace":
        res = trace(sys.argv[2] if len(sys.argv) > 2 else "")
    elif cmd == "whois":
        res = whois(sys.argv[2] if len(sys.argv) > 2 else "")
    elif cmd == "dns":
        res = dns_lookup(sys.argv[2] if len(sys.argv) > 2 else "",
                         sys.argv[3] if len(sys.argv) > 3 else "A",
                         sys.argv[4] if len(sys.argv) > 4 else "")
    elif cmd == "tls":
        res = tls_info(sys.argv[2] if len(sys.argv) > 2 else "",
                       sys.argv[3] if len(sys.argv) > 3 else 443)
    elif cmd == "foreground":
        res = foreground()
    else:
        res = {"ok": False, "error": "неизвестная команда"}
    print(json.dumps(res, ensure_ascii=False))


if __name__ == "__main__":
    main()
